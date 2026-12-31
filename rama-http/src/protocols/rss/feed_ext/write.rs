//! Shared serialization for extension namespaces (`itunes:`, `podcast:`,
//! `dc:`, `dcterms:`, `media:`). These elements are namespace-identical
//! regardless of the host format, so RSS 2.0 and Atom serialization both route
//! through here.

mod podcast_fields;
use jiff::Timestamp;
use quick_xml::{
    Writer,
    events::{BytesEnd, BytesStart, BytesText, Event},
};
use rama_net::uri::Uri;
use std::io::Write;

use super::names::{attr, dc, dcterms, itunes, media, podcast, psc};
use super::podlove::format_start as format_psc_start;
use super::{
    DublinCore, DublinCoreFeed, DublinCoreTerms, DublinCoreTermsFeed, ITunes, ITunesFeed, MediaRss,
    Podcast, PodcastAlternateEnclosure, PodcastFeed, PodcastLocation, PodcastLocationRel,
    PodcastPerson, PodcastRemoteItem, PodloveChapters,
};
use crate::protocols::rss::rss2::format_rss2_date;
use crate::protocols::rss::ser::{
    XmlWriteError, write_escaped_text_elem, write_opt_text_elem, write_text_elem,
};

pub(in crate::protocols::rss) fn write_itunes_feed<W: Write>(
    w: &mut Writer<W>,
    itunes: &ITunesFeed,
) -> Result<(), XmlWriteError> {
    write_opt_text_elem(w, itunes::TITLE_TAG, itunes.title.as_deref())?;
    write_opt_text_elem(w, itunes::AUTHOR_TAG, itunes.author.as_deref())?;
    write_opt_text_elem(w, itunes::SUBTITLE_TAG, itunes.subtitle.as_deref())?;
    write_opt_text_elem(w, itunes::SUMMARY_TAG, itunes.summary.as_deref())?;
    if let Some(img) = &itunes.image {
        let mut tag = BytesStart::new(itunes::IMAGE_TAG);
        tag.push_attribute((attr::HREF, img.as_str()));
        w.write_event(Event::Empty(tag))?;
    }
    for cat in itunes.category_groups() {
        let mut tag = BytesStart::new(itunes::CATEGORY_TAG);
        tag.push_attribute((attr::TEXT, cat.name));
        if cat.subcategories.is_empty() {
            w.write_event(Event::Empty(tag))?;
        } else {
            w.write_event(Event::Start(tag))?;
            for child in cat.subcategories {
                let mut tag = BytesStart::new(itunes::CATEGORY_TAG);
                tag.push_attribute((attr::TEXT, child.as_str()));
                w.write_event(Event::Empty(tag))?;
            }
            w.write_event(Event::End(BytesEnd::new(itunes::CATEGORY_TAG)))?;
        }
    }
    if let Some(explicit) = itunes.explicit {
        write_text_elem(
            w,
            itunes::EXPLICIT_TAG,
            if explicit { "true" } else { "false" },
        )?;
    }
    write_opt_text_elem(w, itunes::TYPE_TAG, itunes.type_.as_deref())?;
    write_opt_text_elem(w, itunes::NEW_FEED_URL_TAG, itunes.new_feed_url.as_deref())?;
    if let Some(block) = itunes.block {
        write_text_elem(w, itunes::BLOCK_TAG, if block { "Yes" } else { "No" })?;
    }
    if let Some(complete) = itunes.complete {
        write_text_elem(w, itunes::COMPLETE_TAG, if complete { "Yes" } else { "No" })?;
    }
    if itunes.owner_name.is_some() || itunes.owner_email.is_some() {
        w.write_event(Event::Start(BytesStart::new(itunes::OWNER_TAG)))?;
        write_opt_text_elem(w, itunes::NAME_TAG, itunes.owner_name.as_deref())?;
        write_opt_text_elem(w, itunes::EMAIL_TAG, itunes.owner_email.as_deref())?;
        w.write_event(Event::End(BytesEnd::new(itunes::OWNER_TAG)))?;
    }
    Ok(())
}

pub(in crate::protocols::rss) fn write_itunes_item<W: Write>(
    w: &mut Writer<W>,
    itunes: &ITunes,
) -> Result<(), XmlWriteError> {
    write_opt_text_elem(w, itunes::TITLE_TAG, itunes.title.as_deref())?;
    write_opt_text_elem(w, itunes::AUTHOR_TAG, itunes.author.as_deref())?;
    write_opt_text_elem(w, itunes::SUBTITLE_TAG, itunes.subtitle.as_deref())?;
    write_opt_text_elem(w, itunes::SUMMARY_TAG, itunes.summary.as_deref())?;
    if let Some(img) = &itunes.image {
        let mut tag = BytesStart::new(itunes::IMAGE_TAG);
        tag.push_attribute((attr::HREF, img.as_str()));
        w.write_event(Event::Empty(tag))?;
    }
    write_opt_text_elem(w, itunes::DURATION_TAG, itunes.duration.as_deref())?;
    if let Some(explicit) = itunes.explicit {
        write_text_elem(
            w,
            itunes::EXPLICIT_TAG,
            if explicit { "true" } else { "false" },
        )?;
    }
    if let Some(ep) = itunes.episode {
        write_text_elem(w, itunes::EPISODE_TAG, &ep.to_string())?;
    }
    if let Some(s) = itunes.season {
        write_text_elem(w, itunes::SEASON_TAG, &s.to_string())?;
    }
    write_opt_text_elem(w, itunes::EPISODE_TYPE_TAG, itunes.episode_type.as_deref())?;
    write_opt_text_elem(w, itunes::KEYWORDS_TAG, itunes.keywords.as_deref())?;
    if let Some(block) = itunes.block {
        write_text_elem(w, itunes::BLOCK_TAG, if block { "Yes" } else { "No" })?;
    }
    Ok(())
}

pub(in crate::protocols::rss) fn write_podcast_feed<W: Write>(
    w: &mut Writer<W>,
    pc: &PodcastFeed,
) -> Result<(), XmlWriteError> {
    write_opt_text_elem(w, podcast::GUID_TAG, pc.guid.as_deref())?;
    if let Some(locked) = pc.locked {
        let body = if locked { "yes" } else { "no" };
        if let Some(owner) = &pc.locked_owner {
            let mut tag = BytesStart::new(podcast::LOCKED_TAG);
            tag.push_attribute((attr::OWNER, owner.as_str()));
            w.write_event(Event::Start(tag))?;
            w.write_event(Event::Text(BytesText::new(body)))?;
            w.write_event(Event::End(BytesEnd::new(podcast::LOCKED_TAG)))?;
        } else {
            write_text_elem(w, podcast::LOCKED_TAG, body)?;
        }
    }
    podcast_fields::write_funding(w, &pc.fundings)?;
    write_opt_text_elem(w, podcast::MEDIUM_TAG, pc.medium.as_deref())?;
    podcast_fields::write_license(w, pc.license.as_deref(), pc.license_url.as_deref())?;
    for person in &pc.persons {
        write_podcast_person(w, person)?;
    }
    for loc in pc.locations() {
        write_podcast_location(w, loc)?;
    }
    for trailer in &pc.trailers {
        let mut tag = BytesStart::new(podcast::TRAILER_TAG);
        tag.push_attribute((attr::URL, trailer.url.as_str()));
        if let Some(pd) = &trailer.pub_date {
            tag.push_attribute((attr::PUB_DATE, format_rss2_date(pd).as_str()));
        }
        if let Some(len) = trailer.length {
            tag.push_attribute((attr::LENGTH, len.to_string().as_str()));
        }
        if let Some(t) = &trailer.type_ {
            tag.push_attribute((attr::TYPE, t.as_str()));
        }
        if let Some(s) = trailer.season {
            tag.push_attribute((attr::SEASON, s.to_string().as_str()));
        }
        w.write_event(Event::Start(tag))?;
        w.write_event(Event::Text(BytesText::new(&trailer.title)))?;
        w.write_event(Event::End(BytesEnd::new(podcast::TRAILER_TAG)))?;
    }
    for ri in &pc.remote_items {
        write_podcast_remote_item(w, ri)?;
    }
    podcast_fields::write_shared_fields(
        w,
        &pc.txts,
        &pc.images,
        pc.chat.as_deref(),
        &pc.social_interacts,
        &pc.values,
    )?;
    podcast_fields::write_feed_fields(w, pc)
}

pub(in crate::protocols::rss) fn write_podcast_item<W: Write>(
    w: &mut Writer<W>,
    pc: &Podcast,
) -> Result<(), XmlWriteError> {
    for tr in &pc.transcripts {
        let mut tag = BytesStart::new(podcast::TRANSCRIPT_TAG);
        tag.push_attribute((attr::URL, tr.url.as_str()));
        tag.push_attribute((attr::TYPE, tr.type_.as_str()));
        if let Some(lang) = &tr.language {
            tag.push_attribute((attr::LANGUAGE, lang.as_str()));
        }
        if let Some(rel) = &tr.rel {
            tag.push_attribute((attr::REL, rel.as_str()));
        }
        w.write_event(Event::Empty(tag))?;
    }
    for alt in &pc.alternate_enclosures {
        write_podcast_alternate_enclosure(w, alt)?;
    }
    if let Some(ch) = &pc.chapters {
        let mut tag = BytesStart::new(podcast::CHAPTERS_TAG);
        tag.push_attribute((attr::URL, ch.url.as_str()));
        tag.push_attribute((attr::TYPE, ch.type_.as_str()));
        w.write_event(Event::Empty(tag))?;
    }
    for sb in &pc.soundbites {
        let mut tag = BytesStart::new(podcast::SOUNDBITE_TAG);
        tag.push_attribute((
            attr::START_TIME,
            sb.start_time.as_secs_f64().to_string().as_str(),
        ));
        tag.push_attribute((
            attr::DURATION,
            sb.duration.as_secs_f64().to_string().as_str(),
        ));
        if let Some(title) = &sb.title {
            w.write_event(Event::Start(tag))?;
            w.write_event(Event::Text(BytesText::new(title)))?;
            w.write_event(Event::End(BytesEnd::new(podcast::SOUNDBITE_TAG)))?;
        } else {
            w.write_event(Event::Empty(tag))?;
        }
    }
    for person in &pc.persons {
        write_podcast_person(w, person)?;
    }
    for loc in pc.locations() {
        write_podcast_location(w, loc)?;
    }
    if let Some(season) = &pc.season {
        let mut tag = BytesStart::new(podcast::SEASON_TAG);
        if let Some(name) = &season.name {
            tag.push_attribute((attr::NAME, name.as_str()));
        }
        w.write_event(Event::Start(tag))?;
        w.write_event(Event::Text(BytesText::new(&season.number.to_string())))?;
        w.write_event(Event::End(BytesEnd::new(podcast::SEASON_TAG)))?;
    }
    if let Some(ep) = &pc.episode
        && ep.number.is_finite()
    {
        // Skip non-finite numbers (NaN/+Inf/-Inf): the parser rejects
        // them too and emitting "NaN" as element text produces a value
        // that no podcast client can interpret.
        let mut tag = BytesStart::new(podcast::EPISODE_TAG);
        if let Some(display) = &ep.display {
            tag.push_attribute((attr::DISPLAY, display.as_str()));
        }
        w.write_event(Event::Start(tag))?;
        w.write_event(Event::Text(BytesText::new(&ep.number.to_string())))?;
        w.write_event(Event::End(BytesEnd::new(podcast::EPISODE_TAG)))?;
    }
    for ri in &pc.remote_items {
        write_podcast_remote_item(w, ri)?;
    }
    podcast_fields::write_shared_fields(
        w,
        &pc.txts,
        &pc.images,
        pc.chat.as_deref(),
        &pc.social_interacts,
        &pc.values,
    )?;
    podcast_fields::write_item_fields(w, pc)
}

fn write_podcast_alternate_enclosure<W: Write>(
    w: &mut Writer<W>,
    alt: &PodcastAlternateEnclosure,
) -> Result<(), XmlWriteError> {
    let mut tag = BytesStart::new(podcast::ALTERNATE_ENCLOSURE_TAG);
    tag.push_attribute((attr::TYPE, alt.type_.as_str()));
    if let Some(length) = alt.length {
        tag.push_attribute((attr::LENGTH, length.to_string().as_str()));
    }
    if let Some(bitrate) = alt.bitrate.filter(|v| v.is_finite() && *v >= 0.0) {
        tag.push_attribute((attr::BITRATE, bitrate.to_string().as_str()));
    }
    if let Some(height) = alt.height {
        tag.push_attribute((attr::HEIGHT, height.to_string().as_str()));
    }
    if let Some(lang) = &alt.lang {
        tag.push_attribute((attr::LANG, lang.as_str()));
    }
    if let Some(title) = &alt.title {
        tag.push_attribute((attr::TITLE, title.as_str()));
    }
    if let Some(rel) = &alt.rel {
        tag.push_attribute((attr::REL, rel.as_str()));
    }
    if let Some(codecs) = &alt.codecs {
        tag.push_attribute((attr::CODECS, codecs.as_str()));
    }
    if alt.default {
        tag.push_attribute((attr::DEFAULT, "true"));
    }
    w.write_event(Event::Start(tag))?;

    for source in &alt.sources {
        let mut tag = BytesStart::new(podcast::SOURCE_TAG);
        let uri = source.uri.to_string();
        tag.push_attribute((attr::URI, uri.as_str()));
        if let Some(content_type) = &source.content_type {
            tag.push_attribute((attr::CONTENT_TYPE, content_type.as_str()));
        }
        w.write_event(Event::Empty(tag))?;
    }

    if let Some(integrity) = &alt.integrity {
        let mut tag = BytesStart::new(podcast::INTEGRITY_TAG);
        tag.push_attribute((attr::TYPE, integrity.type_.as_str()));
        tag.push_attribute((attr::VALUE, integrity.value.as_str()));
        w.write_event(Event::Empty(tag))?;
    }

    w.write_event(Event::End(BytesEnd::new(podcast::ALTERNATE_ENCLOSURE_TAG)))?;
    Ok(())
}

fn write_podcast_remote_item<W: Write>(
    w: &mut Writer<W>,
    ri: &PodcastRemoteItem,
) -> Result<(), XmlWriteError> {
    let mut tag = BytesStart::new(podcast::REMOTE_ITEM_TAG);
    tag.push_attribute((attr::FEED_GUID, ri.feed_guid.as_str()));
    if let Some(item_guid) = &ri.item_guid {
        tag.push_attribute((attr::ITEM_GUID, item_guid.as_str()));
    }
    if let Some(feed_url) = &ri.feed_url {
        tag.push_attribute((attr::FEED_URL, feed_url.as_str()));
    }
    if let Some(title) = &ri.title {
        tag.push_attribute((attr::TITLE, title.as_str()));
    }
    if let Some(medium) = &ri.medium {
        tag.push_attribute((attr::MEDIUM, medium.as_str()));
    }
    w.write_event(Event::Empty(tag))?;
    Ok(())
}

fn write_podcast_person<W: Write>(
    w: &mut Writer<W>,
    person: &PodcastPerson,
) -> Result<(), XmlWriteError> {
    let mut tag = BytesStart::new(podcast::PERSON_TAG);
    if let Some(role) = &person.role {
        tag.push_attribute((attr::ROLE, role.as_str()));
    }
    if let Some(group) = &person.group {
        tag.push_attribute((attr::GROUP, group.as_str()));
    }
    if let Some(img) = &person.img {
        tag.push_attribute((attr::IMG, img.as_str()));
    }
    if let Some(href) = &person.href {
        tag.push_attribute((attr::HREF, href.as_str()));
    }
    w.write_event(Event::Start(tag))?;
    w.write_event(Event::Text(BytesText::new(&person.name)))?;
    w.write_event(Event::End(BytesEnd::new(podcast::PERSON_TAG)))?;
    Ok(())
}

fn write_podcast_location<W: Write>(
    w: &mut Writer<W>,
    loc: &PodcastLocation,
) -> Result<(), XmlWriteError> {
    let mut tag = BytesStart::new(podcast::LOCATION_TAG);
    podcast_fields::push_optional_attribute(
        &mut tag,
        attr::REL,
        loc.rel.as_ref().map(PodcastLocationRel::as_str),
    );
    podcast_fields::push_optional_attribute(&mut tag, attr::COUNTRY, loc.country.as_deref());
    if let Some(geo) = &loc.geo {
        tag.push_attribute((attr::GEO, geo.as_str()));
    }
    if let Some(osm) = &loc.osm {
        tag.push_attribute((attr::OSM, osm.as_str()));
    }
    w.write_event(Event::Start(tag))?;
    w.write_event(Event::Text(BytesText::new(&loc.name)))?;
    w.write_event(Event::End(BytesEnd::new(podcast::LOCATION_TAG)))?;
    Ok(())
}

/// Shared accessor so the item-level [`DublinCore`] and feed-level
/// [`DublinCoreFeed`] (identical field sets) reuse one writer.
trait DcFields {
    fn fields(&self) -> DcView<'_>;
}

struct DcView<'a> {
    title: Option<&'a str>,
    creator: Option<&'a str>,
    subject: Option<&'a str>,
    description: Option<&'a str>,
    publisher: Option<&'a str>,
    contributor: Option<&'a str>,
    date: Option<&'a Timestamp>,
    type_: Option<&'a str>,
    format: Option<&'a str>,
    identifier: Option<&'a str>,
    source: Option<&'a str>,
    language: Option<&'a str>,
    relation: Option<&'a str>,
    coverage: Option<&'a str>,
    rights: Option<&'a str>,
}

macro_rules! impl_dc_fields {
    ($t:ty) => {
        impl DcFields for $t {
            fn fields(&self) -> DcView<'_> {
                DcView {
                    title: self.title.as_deref(),
                    creator: self.creator.as_deref(),
                    subject: self.subject.as_deref(),
                    description: self.description.as_deref(),
                    publisher: self.publisher.as_deref(),
                    contributor: self.contributor.as_deref(),
                    date: self.date.as_ref(),
                    type_: self.type_.as_deref(),
                    format: self.format.as_deref(),
                    identifier: self.identifier.as_deref(),
                    source: self.source.as_deref(),
                    language: self.language.as_deref(),
                    relation: self.relation.as_deref(),
                    coverage: self.coverage.as_deref(),
                    rights: self.rights.as_deref(),
                }
            }
        }
    };
}

impl_dc_fields!(DublinCore);
impl_dc_fields!(DublinCoreFeed);

pub(in crate::protocols::rss) fn write_dc_item_fields<W: Write>(
    w: &mut Writer<W>,
    dc: &DublinCore,
) -> Result<(), XmlWriteError> {
    write_dc_fields(w, &dc.fields())
}

pub(in crate::protocols::rss) fn write_dc_feed_fields<W: Write>(
    w: &mut Writer<W>,
    dc: &DublinCoreFeed,
) -> Result<(), XmlWriteError> {
    write_dc_fields(w, &dc.fields())
}

fn write_dc_fields<W: Write>(w: &mut Writer<W>, view: &DcView<'_>) -> Result<(), XmlWriteError> {
    write_opt_text_elem(w, dc::TITLE_TAG, view.title)?;
    write_opt_text_elem(w, dc::CREATOR_TAG, view.creator)?;
    write_opt_text_elem(w, dc::SUBJECT_TAG, view.subject)?;
    write_opt_text_elem(w, dc::DESCRIPTION_TAG, view.description)?;
    write_opt_text_elem(w, dc::PUBLISHER_TAG, view.publisher)?;
    write_opt_text_elem(w, dc::CONTRIBUTOR_TAG, view.contributor)?;
    if let Some(d) = view.date {
        write_text_elem(w, dc::DATE_TAG, &d.to_string())?;
    }
    write_opt_text_elem(w, dc::TYPE_TAG, view.type_)?;
    write_opt_text_elem(w, dc::FORMAT_TAG, view.format)?;
    write_opt_text_elem(w, dc::IDENTIFIER_TAG, view.identifier)?;
    write_opt_text_elem(w, dc::SOURCE_TAG, view.source)?;
    write_opt_text_elem(w, dc::LANGUAGE_TAG, view.language)?;
    write_opt_text_elem(w, dc::RELATION_TAG, view.relation)?;
    write_opt_text_elem(w, dc::COVERAGE_TAG, view.coverage)?;
    write_opt_text_elem(w, dc::RIGHTS_TAG, view.rights)?;
    Ok(())
}

fn write_uri_elems<W: Write>(
    w: &mut Writer<W>,
    tag: &str,
    values: &[Uri],
) -> Result<(), XmlWriteError> {
    for value in values {
        write_escaped_text_elem(w, tag, &value.to_string())?;
    }
    Ok(())
}

// Item- and feed-level DCTERMS structures share the same field set. Keep the
// element order and URI escaping logic single-sourced for both host formats.
macro_rules! impl_write_dcterms {
    ($name:ident, $t:ty) => {
        pub(in crate::protocols::rss) fn $name<W: Write>(
            w: &mut Writer<W>,
            terms: &$t,
        ) -> Result<(), XmlWriteError> {
            write_uri_elems(w, dcterms::RELATION_TAG, &terms.relation)?;
            write_uri_elems(w, dcterms::CONFORMS_TO_TAG, &terms.conforms_to)?;
            write_uri_elems(w, dcterms::HAS_FORMAT_TAG, &terms.has_format)?;
            write_uri_elems(w, dcterms::IS_FORMAT_OF_TAG, &terms.is_format_of)?;
            write_uri_elems(w, dcterms::HAS_PART_TAG, &terms.has_part)?;
            write_uri_elems(w, dcterms::IS_PART_OF_TAG, &terms.is_part_of)?;
            write_uri_elems(w, dcterms::HAS_VERSION_TAG, &terms.has_version)?;
            write_uri_elems(w, dcterms::IS_VERSION_OF_TAG, &terms.is_version_of)?;
            write_uri_elems(w, dcterms::REFERENCES_TAG, &terms.references)?;
            write_uri_elems(w, dcterms::IS_REFERENCED_BY_TAG, &terms.is_referenced_by)?;
            write_uri_elems(w, dcterms::REPLACES_TAG, &terms.replaces)?;
            write_uri_elems(w, dcterms::IS_REPLACED_BY_TAG, &terms.is_replaced_by)?;
            write_uri_elems(w, dcterms::REQUIRES_TAG, &terms.requires)?;
            write_uri_elems(w, dcterms::IS_REQUIRED_BY_TAG, &terms.is_required_by)?;
            write_uri_elems(w, dcterms::SOURCE_TAG, &terms.source)?;
            Ok(())
        }
    };
}

impl_write_dcterms!(write_dcterms_item_fields, DublinCoreTerms);
impl_write_dcterms!(write_dcterms_feed_fields, DublinCoreTermsFeed);

pub(in crate::protocols::rss) fn write_media_item<W: Write>(
    w: &mut Writer<W>,
    m: &MediaRss,
) -> Result<(), XmlWriteError> {
    for mc in &m.contents {
        let mut tag = BytesStart::new(media::CONTENT_TAG);
        if let Some(url) = &mc.url {
            tag.push_attribute((attr::URL, url.as_str()));
        }
        if let Some(t) = &mc.type_ {
            tag.push_attribute((attr::TYPE, t.as_str()));
        }
        if let Some(medium) = &mc.medium {
            tag.push_attribute((attr::MEDIUM, medium.as_str()));
        }
        if let Some(d) = mc.duration {
            // Media RSS spec: integer seconds. Sub-second precision (if any)
            // is intentionally dropped here.
            tag.push_attribute((attr::DURATION, d.as_secs().to_string().as_str()));
        }
        if let Some(width) = mc.width {
            tag.push_attribute((attr::WIDTH, width.to_string().as_str()));
        }
        if let Some(height) = mc.height {
            tag.push_attribute((attr::HEIGHT, height.to_string().as_str()));
        }
        if let Some(fs) = mc.file_size {
            tag.push_attribute((attr::FILE_SIZE, fs.to_string().as_str()));
        }
        if let Some(br) = mc.bitrate {
            tag.push_attribute((attr::BITRATE, br.to_string().as_str()));
        }
        let has_children = mc.title.is_some() || mc.description.is_some();
        if has_children {
            w.write_event(Event::Start(tag))?;
            write_opt_text_elem(w, media::TITLE_TAG, mc.title.as_deref())?;
            write_opt_text_elem(w, media::DESCRIPTION_TAG, mc.description.as_deref())?;
            w.write_event(Event::End(BytesEnd::new(media::CONTENT_TAG)))?;
        } else {
            w.write_event(Event::Empty(tag))?;
        }
    }
    if let Some(thumb) = &m.thumbnail {
        let mut tag = BytesStart::new(media::THUMBNAIL_TAG);
        tag.push_attribute((attr::URL, thumb.url.as_str()));
        if let Some(width) = thumb.width {
            tag.push_attribute((attr::WIDTH, width.to_string().as_str()));
        }
        if let Some(height) = thumb.height {
            tag.push_attribute((attr::HEIGHT, height.to_string().as_str()));
        }
        w.write_event(Event::Empty(tag))?;
    }
    write_opt_text_elem(w, media::TITLE_TAG, m.title.as_deref())?;
    write_opt_text_elem(w, media::DESCRIPTION_TAG, m.description.as_deref())?;
    write_opt_text_elem(w, media::KEYWORDS_TAG, m.keywords.as_deref())?;
    write_opt_text_elem(w, media::RATING_TAG, m.rating.as_deref())?;
    Ok(())
}

pub(in crate::protocols::rss) fn write_podlove_chapters<W: Write>(
    w: &mut Writer<W>,
    chapters: &PodloveChapters,
) -> Result<(), XmlWriteError> {
    let version = if chapters.version.is_empty() {
        "1.2"
    } else {
        chapters.version.as_str()
    };
    let mut tag = BytesStart::new(psc::CHAPTERS_TAG);
    tag.push_attribute((attr::VERSION, version));
    w.write_event(Event::Start(tag))?;
    for ch in &chapters.chapters {
        let mut t = BytesStart::new(psc::CHAPTER_TAG);
        t.push_attribute((attr::START, format_psc_start(ch.start).as_str()));
        t.push_attribute((attr::TITLE, ch.title.as_str()));
        if let Some(href) = &ch.href {
            t.push_attribute((attr::HREF, href.as_str()));
        }
        if let Some(image) = &ch.image {
            t.push_attribute((attr::IMAGE, image.as_str()));
        }
        w.write_event(Event::Empty(t))?;
    }
    w.write_event(Event::End(BytesEnd::new(psc::CHAPTERS_TAG)))?;
    Ok(())
}
