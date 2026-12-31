//! iTunes podcast extension (<http://www.itunes.com/dtds/podcast-1.0.dtd>).

use rama_net::uri::Uri;
use std::{iter::from_fn, time::Duration};

/// iTunes extension fields for a single podcast episode item.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ITunes {
    pub title: Option<String>,
    pub author: Option<String>,
    pub subtitle: Option<String>,
    pub summary: Option<String>,
    pub image: Option<String>,
    pub duration: Option<String>,
    pub explicit: Option<bool>,
    pub episode: Option<u64>,
    pub season: Option<u64>,
    pub episode_type: Option<String>,
    pub block: Option<bool>,
    pub keywords: Option<String>,
}

/// iTunes extension fields at the feed (channel) level.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ITunesFeed {
    pub author: Option<String>,
    pub owner_name: Option<String>,
    pub owner_email: Option<String>,
    pub image: Option<String>,
    /// Category names in wire order, including subcategories. Clear or
    /// rebuild [`Self::subcategory_indices`] when replacing or reordering names.
    pub categories: Vec<String>,
    /// Indices of names that belong to the preceding root category. Kept
    /// separate to preserve flat feeds and the existing names API. Use
    /// [`Self::category_groups`] for a structured view.
    pub subcategory_indices: Vec<usize>,
    pub explicit: Option<bool>,
    pub type_: Option<String>,
    pub new_feed_url: Option<String>,
    pub block: Option<bool>,
    pub complete: Option<bool>,
    pub title: Option<String>,
    pub subtitle: Option<String>,
    pub summary: Option<String>,
}

/// A category and its ordered child names, borrowing the original feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ITunesCategory<'a> {
    pub name: &'a str,
    pub subcategories: &'a [String],
}

impl ITunesFeed {
    /// Primary category first. Invalid, duplicate and out-of-order child
    /// indices are ignored, never used to index the names directly.
    pub fn category_groups(&self) -> impl Iterator<Item = ITunesCategory<'_>> {
        let mut children = self.subcategory_indices.iter().copied().peekable();
        let mut index = 0;
        from_fn(move || {
            let name = self.categories.get(index)?;
            index += 1;
            let start = index;
            while let Some(&next) = children.peek() {
                if next > index || index >= self.categories.len() {
                    break;
                }
                children.next();
                if next == index {
                    index += 1;
                }
            }
            Some(ITunesCategory {
                name,
                subcategories: &self.categories[start..index],
            })
        })
    }

    #[must_use]
    pub fn image_uri(&self) -> Option<Uri> {
        self.image.as_deref()?.parse().ok()
    }
}

impl ITunes {
    #[must_use]
    pub fn image_uri(&self) -> Option<Uri> {
        self.image.as_deref()?.parse().ok()
    }

    /// Parse seconds, MM:SS or HH:MM:SS. Invalid or overflowing fields
    /// leave the original text available in [`Self::duration`].
    #[must_use]
    pub fn duration(&self) -> Option<Duration> {
        let mut seconds = 0u64;
        for (index, field) in self.duration.as_deref()?.trim().split(':').enumerate() {
            if index > 2 || !field.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let value = field.parse::<u64>().ok()?;
            if index > 0 && value >= 60 {
                return None;
            }
            seconds = seconds.checked_mul(60)?.checked_add(value)?;
        }
        Some(Duration::from_secs(seconds))
    }
}
