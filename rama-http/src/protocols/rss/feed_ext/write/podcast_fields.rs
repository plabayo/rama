//! Serialization for the Podcast Namespace containers and their children.
use super::write_podcast_remote_item;
use crate::protocols::rss::{
    feed_ext::{
        names::{attr, podcast},
        podcast::{
            Podcast, PodcastChat, PodcastFeed, PodcastFunding, PodcastImage, PodcastRecurrenceRule,
            PodcastRemoteItem, PodcastSocialInteract, PodcastTxt, PodcastTxtPurpose, PodcastValue,
            PodcastValueRecipient,
        },
    },
    rss2::write_rss2_item_fields,
    ser::{XmlWriteError, write_opt_text_elem},
};
use quick_xml::{
    Writer,
    events::{BytesEnd, BytesStart, BytesText, Event},
};
use rama_utils::str::smol_str::ToSmolStr;
use std::io::Write;

pub(super) fn push_optional_attribute(tag: &mut BytesStart<'_>, name: &str, value: Option<&str>) {
    if let Some(value) = value {
        tag.push_attribute((name, value));
    }
}

fn push_u64_attribute(tag: &mut BytesStart<'_>, name: &str, value: Option<u64>) {
    if let Some(value) = value {
        tag.push_attribute((name, value.to_smolstr().as_str()));
    }
}

fn bool_literal(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn write_text_element<W: Write>(
    w: &mut Writer<W>,
    tag: &BytesStart<'_>,
    value: &str,
) -> Result<(), XmlWriteError> {
    w.write_event(Event::Start(tag.borrow()))?;
    w.write_event(Event::Text(BytesText::new(value)))?;
    w.write_event(Event::End(tag.to_end()))?;
    Ok(())
}

pub(super) fn write_funding<W: Write>(
    w: &mut Writer<W>,
    fundings: &[PodcastFunding],
) -> Result<(), XmlWriteError> {
    for f in fundings {
        let mut tag = BytesStart::new(podcast::FUNDING_TAG);
        tag.push_attribute((attr::URL, f.url.as_str()));
        if let Some(title) = &f.title {
            w.write_event(Event::Start(tag))?;
            w.write_event(Event::Text(BytesText::new(title)))?;
            w.write_event(Event::End(BytesEnd::new(podcast::FUNDING_TAG)))?;
        } else {
            w.write_event(Event::Empty(tag))?;
        }
    }
    Ok(())
}

pub(super) fn write_license<W: Write>(
    w: &mut Writer<W>,
    license: Option<&str>,
    url: Option<&str>,
) -> Result<(), XmlWriteError> {
    if url.is_none() {
        return write_opt_text_elem(w, podcast::LICENSE_TAG, license);
    }
    if let Some(license) = license {
        let mut tag = BytesStart::new(podcast::LICENSE_TAG);
        push_optional_attribute(&mut tag, attr::URL, url);
        write_text_element(w, &tag, license)?;
    }
    Ok(())
}

fn write_references<W: Write>(
    w: &mut Writer<W>,
    name: &str,
    items: &[PodcastRemoteItem],
) -> Result<(), XmlWriteError> {
    w.write_event(Event::Start(BytesStart::new(name)))?;
    for item in items {
        write_podcast_remote_item(w, item)?;
    }
    w.write_event(Event::End(BytesEnd::new(name)))?;
    Ok(())
}

pub(super) fn write_feed_fields<W: Write>(
    w: &mut Writer<W>,
    pc: &PodcastFeed,
) -> Result<(), XmlWriteError> {
    if let Some(schedule) = &pc.update_frequency {
        let mut tag = BytesStart::new(podcast::UPDATE_FREQUENCY_TAG);
        push_optional_attribute(
            &mut tag,
            attr::COMPLETE,
            schedule.complete.map(bool_literal),
        );
        push_optional_attribute(&mut tag, attr::DTSTART, schedule.dtstart.as_deref());
        push_optional_attribute(
            &mut tag,
            attr::RRULE,
            schedule.rrule.as_ref().map(PodcastRecurrenceRule::as_str),
        );
        write_text_element(w, &tag, &schedule.text)?;
    }
    if let Some(enabled) = pc.podping {
        let mut tag = BytesStart::new(podcast::PODPING_TAG);
        tag.push_attribute((attr::USES_PODPING, bool_literal(enabled)));
        w.write_event(Event::Empty(tag))?;
    }
    for block in &pc.blocks {
        let mut tag = BytesStart::new(podcast::BLOCK_TAG);
        push_optional_attribute(&mut tag, attr::ID, block.id.as_deref());
        write_text_element(w, &tag, if block.blocked { "yes" } else { "no" })?;
    }
    if let Some(publisher) = &pc.publisher {
        write_references(w, podcast::PUBLISHER_TAG, &publisher.remote_items)?;
    }
    if let Some(podroll) = &pc.podroll {
        write_references(w, podcast::PODROLL_TAG, &podroll.remote_items)?;
    }
    for live in &pc.live_items {
        let mut tag = BytesStart::new(podcast::LIVE_ITEM_TAG);
        // Unqualified children are RSS fields even inside an Atom document.
        tag.push_attribute(("xmlns", ""));
        tag.push_attribute((attr::STATUS, live.status.as_str()));
        tag.push_attribute((attr::START, live.start.as_str()));
        push_optional_attribute(&mut tag, attr::END, live.end.as_deref());
        w.write_event(Event::Start(tag))?;
        write_rss2_item_fields(w, &live.item)?;
        w.write_event(Event::End(BytesEnd::new(podcast::LIVE_ITEM_TAG)))?;
    }
    Ok(())
}

pub(super) fn write_item_fields<W: Write>(
    w: &mut Writer<W>,
    pc: &Podcast,
) -> Result<(), XmlWriteError> {
    write_funding(w, &pc.fundings)?;
    write_license(w, pc.license.as_deref(), pc.license_url.as_deref())?;
    for link in &pc.content_links {
        let mut tag = BytesStart::new(podcast::CONTENT_LINK_TAG);
        tag.push_attribute((attr::HREF, link.href.as_ref()));
        write_text_element(w, &tag, &link.title)?;
    }
    Ok(())
}

pub(super) fn write_shared_fields<W: Write>(
    w: &mut Writer<W>,
    txts: &[PodcastTxt],
    images: &[PodcastImage],
    chat: Option<&PodcastChat>,
    threads: &[PodcastSocialInteract],
    values: &[PodcastValue],
) -> Result<(), XmlWriteError> {
    for txt in txts {
        let mut tag = BytesStart::new(podcast::TXT_TAG);
        push_optional_attribute(
            &mut tag,
            attr::PURPOSE,
            txt.purpose.as_ref().map(PodcastTxtPurpose::as_str),
        );
        write_text_element(w, &tag, &txt.text)?;
    }
    for image in images {
        let mut tag = BytesStart::new(podcast::IMAGE_TAG);
        tag.push_attribute((attr::HREF, image.href.as_ref()));
        push_optional_attribute(&mut tag, attr::ALT, image.alt.as_deref());
        push_optional_attribute(&mut tag, attr::ASPECT_RATIO, image.aspect_ratio.as_deref());
        push_u64_attribute(&mut tag, attr::WIDTH, image.width);
        push_u64_attribute(&mut tag, attr::HEIGHT, image.height);
        push_optional_attribute(&mut tag, attr::TYPE, image.type_.as_deref());
        push_optional_attribute(&mut tag, attr::PURPOSE, image.purpose.as_deref());
        w.write_event(Event::Empty(tag))?;
    }
    if let Some(chat) = chat {
        let mut tag = BytesStart::new(podcast::CHAT_TAG);
        tag.push_attribute((attr::SERVER, chat.server.as_ref()));
        tag.push_attribute((attr::PROTOCOL, chat.protocol.as_str()));
        push_optional_attribute(&mut tag, attr::ACCOUNT_ID, chat.account_id.as_deref());
        push_optional_attribute(&mut tag, attr::SPACE, chat.space.as_deref());
        w.write_event(Event::Empty(tag))?;
    }
    for thread in threads {
        let mut tag = BytesStart::new(podcast::SOCIAL_INTERACT_TAG);
        tag.push_attribute((attr::PROTOCOL, thread.protocol.as_str()));
        push_optional_attribute(&mut tag, attr::URI, thread.uri.as_deref());
        push_optional_attribute(&mut tag, attr::ACCOUNT_ID, thread.account_id.as_deref());
        push_optional_attribute(&mut tag, attr::ACCOUNT_URL, thread.account_url.as_deref());
        push_u64_attribute(&mut tag, attr::PRIORITY, thread.priority);
        w.write_event(Event::Empty(tag))?;
    }
    for value in values {
        let mut tag = BytesStart::new(podcast::VALUE_TAG);
        tag.push_attribute((attr::TYPE, value.type_.as_str()));
        tag.push_attribute((attr::METHOD, value.method.as_str()));
        push_optional_attribute(&mut tag, attr::SUGGESTED, value.suggested.as_deref());
        w.write_event(Event::Start(tag))?;
        write_recipients(w, &value.recipients)?;
        for split in &value.time_splits {
            let mut tag = BytesStart::new(podcast::VALUE_TIME_SPLIT_TAG);
            tag.push_attribute((
                attr::START_TIME,
                split.start_time.as_secs_f64().to_smolstr().as_str(),
            ));
            tag.push_attribute((
                attr::DURATION,
                split.duration.as_secs_f64().to_smolstr().as_str(),
            ));
            if let Some(start) = split.remote_start_time {
                tag.push_attribute((
                    attr::REMOTE_START_TIME,
                    start.as_secs_f64().to_smolstr().as_str(),
                ));
            }
            push_optional_attribute(
                &mut tag,
                attr::REMOTE_PERCENTAGE,
                split.remote_percentage.as_deref(),
            );
            w.write_event(Event::Start(tag))?;
            write_recipients(w, &split.recipients)?;
            for item in &split.remote_items {
                write_podcast_remote_item(w, item)?;
            }
            w.write_event(Event::End(BytesEnd::new(podcast::VALUE_TIME_SPLIT_TAG)))?;
        }
        w.write_event(Event::End(BytesEnd::new(podcast::VALUE_TAG)))?;
    }
    Ok(())
}

fn write_recipients<W: Write>(
    w: &mut Writer<W>,
    recipients: &[PodcastValueRecipient],
) -> Result<(), XmlWriteError> {
    for recipient in recipients {
        let mut tag = BytesStart::new(podcast::VALUE_RECIPIENT_TAG);
        tag.push_attribute((attr::TYPE, recipient.type_.as_str()));
        tag.push_attribute((attr::ADDRESS, recipient.address.as_ref()));
        push_u64_attribute(&mut tag, attr::SPLIT, Some(recipient.split));
        push_optional_attribute(&mut tag, attr::NAME, recipient.name.as_deref());
        push_optional_attribute(&mut tag, attr::CUSTOM_KEY, recipient.custom_key.as_deref());
        push_optional_attribute(
            &mut tag,
            attr::CUSTOM_VALUE,
            recipient.custom_value.as_deref(),
        );
        push_optional_attribute(&mut tag, attr::FEE, recipient.fee.map(bool_literal));
        w.write_event(Event::Empty(tag))?;
    }
    Ok(())
}
