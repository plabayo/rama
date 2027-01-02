use std::{fmt, str::FromStr};

use crate::{Error, HeaderDecode, HeaderEncode, TypedHeader};
use UsagePreference::{Allow, Disallow};
use rama_http_types::{
    HeaderName, HeaderValue, header,
    utils::structured_fields::{BareItem, DictionaryValue, parse_dictionary},
};
use rama_utils::macros::generate_set_and_with;

/// An explicit decision for a use of content. An absent preference is unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UsagePreference {
    /// Allow this use.
    Allow,
    /// Disallow this use.
    Disallow,
}

impl UsagePreference {
    /// Resolve independent preferences. Denial wins over permission, and
    /// either explicit choice wins over an unknown preference.
    pub fn combine(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (Some(Self::Disallow), _) | (_, Some(Self::Disallow)) => Some(Self::Disallow),
            _ => a.or(b),
        }
    }
}

/// Preferences for use of a representation, independent of permission to crawl.
///
/// Uses draft-ietf-aipref-vocab-09 ([vocabulary](https://datatracker.ietf.org/doc/html/draft-ietf-aipref-vocab))
/// and draft-ietf-aipref-attach-05 ([HTTP field](https://datatracker.ietf.org/doc/html/draft-ietf-aipref-attach)).
/// Projects the recognized categories from a Structured Fields dictionary.
/// Unknown keys and parameters are validated and discarded. The final value
/// for each key wins, including unrecognized values (no preference).
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ContentUsage {
    /// Training AI models.
    pub train_ai: Option<UsagePreference>,
    /// AI use as defined in the vocabulary.
    pub ai_use: Option<UsagePreference>,
    /// Search indexing and presentation.
    pub search: Option<UsagePreference>,
}

impl ContentUsage {
    generate_set_and_with! {
        /// Set the preference for training.
        pub fn train_ai(mut self, preference: UsagePreference) -> Self {
            self.train_ai = Some(preference);
            self
        }
    }

    generate_set_and_with! {
        /// Set the preference for AI use.
        pub fn ai_use(mut self, preference: UsagePreference) -> Self {
            self.ai_use = Some(preference);
            self
        }
    }

    generate_set_and_with! {
        /// Set the preference for search.
        pub fn search(mut self, preference: UsagePreference) -> Self {
            self.search = Some(preference);
            self
        }
    }

    /// Combine independent statements, resolving conflicts per category in
    /// favor of the most restrictive preference (vocabulary §5).
    #[must_use]
    pub fn combine(self, other: Self) -> Self {
        Self {
            train_ai: UsagePreference::combine(self.train_ai, other.train_ai),
            ai_use: UsagePreference::combine(self.ai_use, other.ai_use),
            search: UsagePreference::combine(self.search, other.search),
        }
    }

    /// Parse one combined field value without allocating.
    pub fn parse(value: &[u8]) -> Result<Self, Error> {
        let mut usage = Self::default();
        parse_dictionary(value, |key, value| {
            // RFC 9651 §4.2.3.3 already rejects uppercase dictionary keys.
            // AIPREF preference tokens are case-sensitive as well.
            let slot = match key {
                "train-ai" => &mut usage.train_ai,
                "ai-use" => &mut usage.ai_use,
                "search" => &mut usage.search,
                _ => return,
            };
            *slot = match value {
                DictionaryValue::Item(BareItem::Token("y")) => Some(UsagePreference::Allow),
                DictionaryValue::Item(BareItem::Token("n")) => Some(UsagePreference::Disallow),
                _ => None,
            };
        })
        .map_err(|_error| Error::invalid())?;
        Ok(usage)
    }
}

impl FromStr for ContentUsage {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value.as_bytes())
    }
}

impl ContentUsage {
    /// Canonical field value, omitted for an empty dictionary (RFC 9651 §4.1).
    #[must_use]
    pub fn field_value(self) -> Option<HeaderValue> {
        let wire = self.as_str();
        (!wire.is_empty()).then(|| HeaderValue::from_static(wire))
    }

    /// The three independent decisions fit in a small static lookup table.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match (self.train_ai, self.ai_use, self.search) {
            (None, None, None) => "",
            (None, None, Some(Allow)) => "search=y",
            (None, None, Some(Disallow)) => "search=n",
            (None, Some(Allow), None) => "ai-use=y",
            (None, Some(Allow), Some(Allow)) => "ai-use=y, search=y",
            (None, Some(Allow), Some(Disallow)) => "ai-use=y, search=n",
            (None, Some(Disallow), None) => "ai-use=n",
            (None, Some(Disallow), Some(Allow)) => "ai-use=n, search=y",
            (None, Some(Disallow), Some(Disallow)) => "ai-use=n, search=n",
            (Some(Allow), None, None) => "train-ai=y",
            (Some(Allow), None, Some(Allow)) => "train-ai=y, search=y",
            (Some(Allow), None, Some(Disallow)) => "train-ai=y, search=n",
            (Some(Allow), Some(Allow), None) => "train-ai=y, ai-use=y",
            (Some(Allow), Some(Allow), Some(Allow)) => "train-ai=y, ai-use=y, search=y",
            (Some(Allow), Some(Allow), Some(Disallow)) => "train-ai=y, ai-use=y, search=n",
            (Some(Allow), Some(Disallow), None) => "train-ai=y, ai-use=n",
            (Some(Allow), Some(Disallow), Some(Allow)) => "train-ai=y, ai-use=n, search=y",
            (Some(Allow), Some(Disallow), Some(Disallow)) => "train-ai=y, ai-use=n, search=n",
            (Some(Disallow), None, None) => "train-ai=n",
            (Some(Disallow), None, Some(Allow)) => "train-ai=n, search=y",
            (Some(Disallow), None, Some(Disallow)) => "train-ai=n, search=n",
            (Some(Disallow), Some(Allow), None) => "train-ai=n, ai-use=y",
            (Some(Disallow), Some(Allow), Some(Allow)) => "train-ai=n, ai-use=y, search=y",
            (Some(Disallow), Some(Allow), Some(Disallow)) => "train-ai=n, ai-use=y, search=n",
            (Some(Disallow), Some(Disallow), None) => "train-ai=n, ai-use=n",
            (Some(Disallow), Some(Disallow), Some(Allow)) => "train-ai=n, ai-use=n, search=y",
            (Some(Disallow), Some(Disallow), Some(Disallow)) => "train-ai=n, ai-use=n, search=n",
        }
    }
}

impl fmt::Display for ContentUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TypedHeader for ContentUsage {
    fn name() -> &'static HeaderName {
        &header::CONTENT_USAGE
    }
}

impl HeaderDecode for ContentUsage {
    fn decode<'i, I: Iterator<Item = &'i HeaderValue>>(values: &mut I) -> Result<Self, Error> {
        super::decode_dictionary(values, Self::parse)
    }
}

impl HeaderEncode for ContentUsage {
    fn encode<E: Extend<HeaderValue>>(&self, values: &mut E) {
        values.extend(self.field_value());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HeaderMapExt;
    use rama_http_types::HeaderMap;

    #[test]
    fn all_preference_combinations_round_trip() {
        let choices = [None, Some(Allow), Some(Disallow)];
        for train_ai in choices {
            for ai_use in choices {
                for search in choices {
                    let usage = ContentUsage {
                        train_ai,
                        ai_use,
                        search,
                    };
                    let mut headers = HeaderMap::new();
                    headers.typed_insert(ContentUsage::default().with_search(Allow));
                    headers.typed_insert(usage);
                    if usage == ContentUsage::default() {
                        assert!(headers.is_empty());
                        continue;
                    }
                    assert_eq!(headers.typed_get::<ContentUsage>(), Some(usage));
                    assert_eq!(headers["content-usage"], usage.to_string());
                }
            }
        }
    }

    #[test]
    fn dictionary_projection_and_last_value_across_lines() {
        let values = [
            HeaderValue::from_static("train-ai=n, ai-use=y, search=n, future=(1 2)"),
            HeaderValue::from_static("train-ai=y;version=2, ai-use=?1, search=\"n\""),
        ];
        let usage = ContentUsage::decode(&mut values.iter()).unwrap();
        assert_eq!(usage, ContentUsage::default().with_train_ai(Allow));
        for value in ["search", "search=Y", "ai-use=(n)", "train-ai=n, train-ai"] {
            assert_eq!(
                value.parse::<ContentUsage>().unwrap(),
                ContentUsage::default()
            );
        }
        for value in [
            "Search=n",
            "search=n,",
            "train-ai=n, future=(bad",
            "ai-use=\r\ny",
        ] {
            assert!(value.parse::<ContentUsage>().is_err(), "{value}");
        }
        ContentUsage::decode(&mut std::iter::empty()).unwrap_err();
    }
}
