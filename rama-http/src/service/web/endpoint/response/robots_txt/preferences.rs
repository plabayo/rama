//! Purpose-specific preferences, evaluated independently of crawl permissions.
use super::{Directive, RobotsClientRules, robots_path_matches};
use crate::headers::{ContentUsage, UsagePreference};
use rama_utils::macros::{generate_set_and_with, match_ignore_ascii_case_str};
use std::fmt;

/// A [Content Signal](https://contentsignals.org/) in robots.txt.
/// AI input and training are distinct. Omitted categories convey no decision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContentSignal {
    /// Model training or fine-tuning.
    pub ai_train: Option<UsagePreference>,
    /// Input to an AI model at inference time.
    pub ai_input: Option<UsagePreference>,
    /// Search indexing and results.
    pub search: Option<UsagePreference>,
}

impl ContentSignal {
    generate_set_and_with! {
        /// Set the training signal.
        pub fn ai_train(mut self, preference: UsagePreference) -> Self {
            self.ai_train = Some(preference);
            self
        }
    }

    generate_set_and_with! {
        /// Set the inference signal.
        pub fn ai_input(mut self, preference: UsagePreference) -> Self {
            self.ai_input = Some(preference);
            self
        }
    }

    generate_set_and_with! {
        /// Set the search signal.
        pub fn search(mut self, preference: UsagePreference) -> Self {
            self.search = Some(preference);
            self
        }
    }

    fn parse(value: &str, strict: bool) -> Option<Self> {
        let mut signal = Self::default();
        let mut malformed = false;
        for entry in value.split(',') {
            let Some((key, value)) = entry.split_once('=') else {
                if strict {
                    return None;
                }
                malformed = true;
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            let slot = match_ignore_ascii_case_str! {
                match (key) {
                    "ai-train" => &mut signal.ai_train,
                    "ai-input" => &mut signal.ai_input,
                    "search" => &mut signal.search,
                    _ => {
                        if key.is_empty() || value.is_empty() || value.contains('=') {
                            if strict { return None; }
                            malformed = true;
                        }
                        continue;
                    },
                }
            };
            *slot = Some(match_ignore_ascii_case_str! {
                match (value) {
                    "yes" => UsagePreference::Allow,
                    "no" => UsagePreference::Disallow,
                    _ => {
                        if strict { return None; }
                        malformed = true;
                        continue;
                    },
                }
            });
        }
        // Only well-formed unknown-only statements may shadow a broader rule.
        if malformed && signal == Self::default() {
            return None;
        }
        Some(signal)
    }
}

impl fmt::Display for ContentSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut sep = "";
        for (key, value) in [
            ("ai-train", self.ai_train),
            ("ai-input", self.ai_input),
            ("search", self.search),
        ] {
            if let Some(preference) = value {
                let token = match preference {
                    UsagePreference::Allow => "yes",
                    UsagePreference::Disallow => "no",
                };
                write!(f, "{sep}{key}={token}")?;
                sep = ", ";
            }
        }
        Ok(())
    }
}

/// The vocabulary used by a robots preference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RobotsPreferenceValue {
    /// IETF AIPREF Content-Usage.
    Usage(ContentUsage),
    /// Content-Signal.
    Signal(ContentSignal),
}

/// A malformed preference cannot be serialized as a robots directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidPreference {
    /// At least one decision is required.
    Empty,
    /// Expected an absolute encoded path without a fragment.
    Path,
}

impl fmt::Display for InvalidPreference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "missing robots preference",
            Self::Path => "invalid robots preference path",
        })
    }
}

impl std::error::Error for InvalidPreference {}

/// A group-wide or path-scoped preference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RobotsPreference {
    path: Box<str>,
    value: RobotsPreferenceValue,
    // Preserve an unknown-only statement. Dropping it would expose the
    // less specific rule it shadows, and an empty directive is invalid.
    unknown: Option<Box<str>>,
}

impl TryFrom<ContentUsage> for RobotsPreference {
    type Error = InvalidPreference;

    fn try_from(usage: ContentUsage) -> Result<Self, Self::Error> {
        Self::new(RobotsPreferenceValue::Usage(usage), None)
    }
}

impl TryFrom<ContentSignal> for RobotsPreference {
    type Error = InvalidPreference;

    fn try_from(signal: ContentSignal) -> Result<Self, Self::Error> {
        Self::new(RobotsPreferenceValue::Signal(signal), None)
    }
}

impl RobotsPreference {
    fn new(
        value: RobotsPreferenceValue,
        original: Option<&str>,
    ) -> Result<Self, InvalidPreference> {
        let empty = match value {
            RobotsPreferenceValue::Usage(usage) => usage == ContentUsage::default(),
            RobotsPreferenceValue::Signal(signal) => signal == ContentSignal::default(),
        };
        let unknown = if empty {
            Some(original.ok_or(InvalidPreference::Empty)?.into())
        } else {
            None
        };
        Ok(Self {
            path: Box::default(),
            value,
            unknown,
        })
    }

    /// The decisions carried by this rule.
    #[must_use]
    pub fn value(&self) -> RobotsPreferenceValue {
        self.value
    }

    generate_set_and_with! {
        /// Scope the directive to an encoded robots path. Reject fragments,
        /// whitespace and control characters that could change the rule.
        pub fn path(mut self, pattern: impl Into<Box<str>>) -> Result<Self, InvalidPreference> {
            let pattern = pattern.into();
            if !pattern.starts_with('/') || pattern.chars().any(|c| c == '#' || c.is_control() || c.is_whitespace()) {
                return Err(InvalidPreference::Path);
            }
            self.path = pattern;
            Ok(self)
        }
    }

    /// The encoded pattern, empty for an unscoped preference.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    pub(super) fn parse(directive: Directive, value: &str, strict: bool) -> Option<Self> {
        let (path, value) = if value.starts_with('/') {
            let (path, value) = value.split_once([' ', '\t'])?;
            (Some(path), value.trim_start_matches([' ', '\t']))
        } else {
            (None, value)
        };
        if value.is_empty() || value.contains(['\r', '\n']) {
            return None;
        }
        let decision = if directive == Directive::Usage {
            RobotsPreferenceValue::Usage(ContentUsage::parse(value.as_bytes()).ok()?)
        } else {
            RobotsPreferenceValue::Signal(ContentSignal::parse(value, strict)?)
        };
        let rule = Self::new(decision, Some(value)).ok()?;
        match path {
            None => Some(rule),
            Some(path) => rule.try_with_path(path).ok(),
        }
    }
}

impl fmt::Display for RobotsPreference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.value {
            RobotsPreferenceValue::Usage(_) => "Content-Usage: ",
            RobotsPreferenceValue::Signal(_) => "Content-Signal: ",
        })?;
        if !self.path.is_empty() {
            write!(f, "{} ", self.path)?;
        }
        if let Some(raw) = &self.unknown {
            return f.write_str(raw);
        }
        match self.value {
            RobotsPreferenceValue::Usage(usage) => usage.fmt(f),
            RobotsPreferenceValue::Signal(signal) => signal.fmt(f),
        }
    }
}

impl RobotsClientRules<'_> {
    /// Combine the most specific Content-Usage statements. Equal specificity
    /// favors disallow per category. Disallowed paths have no preferences.
    #[must_use]
    pub fn content_usage(&self, path: &str) -> Option<ContentUsage> {
        self.matching(
            path,
            |value| match value {
                RobotsPreferenceValue::Usage(usage) => Some(usage),
                _ => None,
            },
            ContentUsage::combine,
        )
    }

    /// Rama applies longest-match and deny-on-tie to Content Signals too.
    /// Their vocabulary does not specify how overlapping paths interact.
    #[must_use]
    pub fn content_signal(&self, path: &str) -> Option<ContentSignal> {
        self.matching(
            path,
            |value| match value {
                RobotsPreferenceValue::Signal(signal) => Some(signal),
                _ => None,
            },
            |a, b| ContentSignal {
                ai_train: UsagePreference::combine(a.ai_train, b.ai_train),
                ai_input: UsagePreference::combine(a.ai_input, b.ai_input),
                search: UsagePreference::combine(a.search, b.search),
            },
        )
    }

    fn matching<T>(
        &self,
        path: &str,
        select: impl Fn(RobotsPreferenceValue) -> Option<T>,
        combine: impl Fn(T, T) -> T,
    ) -> Option<T> {
        if !self.is_allowed(path) {
            return None;
        }
        let mut best = None;
        let mut length = 0;
        for rule in self.groups.iter().flat_map(|group| &group.preferences) {
            let Some(value) = select(rule.value) else {
                continue;
            };
            let n = rule.path.len();
            if n < length || (n != 0 && !robots_path_matches(rule.path(), path)) {
                continue;
            }
            best = Some(match best {
                Some(previous) if n == length => combine(previous, value),
                _ => value,
            });
            length = n;
        }
        best
    }
}

#[cfg(test)]
mod tests {
    use super::super::{RobotsGroup, RobotsTxt};
    use super::*;
    use UsagePreference::{Allow, Disallow};

    #[test]
    fn acquisition_and_preference_scopes_are_independent() {
        let doc = RobotsTxt::parse_strict(
            "User-agent: *\r\nAllow: /\r\nDisallow: /never/\n\
             content-USAGE: train-ai=n\nContent-Usage: /ok/\ttrain-ai=y # comment\n\
             Content-Signal: ai-train=no, search=yes, ai-input=no\n\
             User-agent: *\nContent-Usage: /ok/ search=n\n\
             User-agent: ExampleBot\nAllow: /\nContent-Usage: search=y",
        )
        .unwrap();
        assert_eq!(doc.groups.len(), 3);
        assert_eq!(RobotsTxt::parse_strict(&doc.to_string()).unwrap(), doc);
        let other = doc.rules_for("OtherBot");
        assert!(other.is_allowed("/ok/page"));
        assert_eq!(other.content_usage("/never/test"), None);
        assert_eq!(other.content_signal("/never/test"), None);
        assert_eq!(
            other.content_usage("/test").unwrap().train_ai,
            Some(Disallow)
        );
        assert_eq!(
            other.content_usage("/ok/page").unwrap(),
            ContentUsage::default()
                .with_train_ai(Allow)
                .with_search(Disallow)
        );
        assert_eq!(
            other.content_signal("/ok/page").unwrap(),
            ContentSignal {
                ai_train: Some(Disallow),
                search: Some(Allow),
                ai_input: Some(Disallow)
            }
        );
        let named = doc.rules_for("ExampleBot/1.0");
        assert!(named.is_allowed("/never/test"));
        assert_eq!(named.content_usage("/ok/page").unwrap().search, Some(Allow));
        assert_eq!(named.content_signal("/test"), None);
    }

    #[test]
    fn encoded_paths_are_scoped_and_safe_to_render() {
        let usage = ContentUsage::default().with_ai_use(Disallow);
        for invalid in ["", "relative", "/#fragment", "/a b", "/\nAllow: /", "/\t"] {
            RobotsPreference::try_from(usage)
                .unwrap()
                .try_with_path(invalid)
                .unwrap_err();
        }
        let doc = RobotsTxt::new().with_group(
            RobotsGroup::new("*").with_preference(
                RobotsPreference::try_from(usage)
                    .unwrap()
                    .try_with_path("/show/a%20b/*$")
                    .unwrap(),
            ),
        );
        assert!(
            doc.to_string()
                .contains("Content-Usage: /show/a%20b/*$ ai-use=n")
        );
        let rules = doc.rules_for("Bot");
        assert_eq!(rules.content_usage("/show/a%20b/episode"), Some(usage));
        assert_eq!(rules.content_usage("/show/a%20bb/"), None);
    }

    #[test]
    fn malformed_directives_cannot_change_crawl_rules() {
        for line in [
            "Content-Usage: /path",
            "Content-Usage: train-ai=n,",
            "Content-Usage train-ai=n",
            "Crawl-delay: -1",
            "Crawl-delay: NaN",
            "Crawl-delay: inf",
        ] {
            let input = format!("User-agent: *\n{line}\nDisallow: /");
            assert_eq!(RobotsTxt::parse_strict(&input).unwrap_err().line, 2);
            let doc = RobotsTxt::parse(&input);
            assert!(!doc.rules_for("Bot").is_allowed("/public"));
            assert!(doc.groups[0].preferences.is_empty());
        }
    }

    #[test]
    fn equal_scopes_deny_and_more_specific_scopes_replace() {
        let doc = RobotsTxt::parse_strict("User-agent: *\nContent-Usage: train-ai=n, ai-use=y\nContent-Usage: /a train-ai=n, search=y\nContent-Usage: /a train-ai=y, search=n\nContent-Signal: /a AI-input = NO, Search = yes").unwrap();
        let rules = doc.rules_for("Bot");
        assert_eq!(
            rules.content_usage("/abc"),
            Some(
                ContentUsage::default()
                    .with_train_ai(Disallow)
                    .with_search(Disallow)
            )
        );
        assert_eq!(
            rules.content_signal("/abc"),
            Some(
                ContentSignal::default()
                    .with_ai_input(Disallow)
                    .with_search(Allow)
            )
        );
        assert_eq!(rules.content_signal("/b"), None);
    }

    #[test]
    fn long_patterns_and_many_stars_use_bounded_stack() {
        let path = format!("/{}", "a".repeat(100_000));
        assert!(robots_path_matches(&path, &path));
        assert!(!robots_path_matches(
            &format!("/{}b", "*a".repeat(64)),
            &path
        ));
        assert!(robots_path_matches("/a**b*c$", "/aabbcc"));
        assert!(!robots_path_matches("/a**b*c$", "/aabbccd"));
    }

    #[test]
    fn unknown_only_scopes_survive_serialization() {
        let doc = RobotsTxt::parse_strict("User-agent: *\nDisallow:\nContent-Usage: train-ai=n\nContent-Usage: /a future=y\nContent-Usage: /b search=\"n\"\nContent-Signal: /c future=yes").unwrap();
        assert_eq!(doc, RobotsTxt::parse_strict(&doc.to_string()).unwrap());
        let rules = doc.rules_for("Bot");
        assert_eq!(rules.content_usage("/a"), Some(ContentUsage::default()));
        assert_eq!(rules.content_usage("/b"), Some(ContentUsage::default()));
        assert_eq!(rules.content_usage("/c").unwrap().train_ai, Some(Disallow));
        RobotsPreference::try_from(ContentUsage::default()).unwrap_err();
        RobotsPreference::try_from(ContentSignal::default()).unwrap_err();
    }

    #[test]
    fn tolerate_bad_members_without_merging_agent_groups() {
        for line in [
            "Content-Usage: train-ai=n,",
            "Crawl-delay: nope",
            "Content-Usage train-ai=n # note: test",
            "Content-Usage /a:b train-ai=n",
            "Content-Signal /a:b ai-train=no",
            "Content-Usage ",
            "Crawl-delay 1:30",
        ] {
            let input = format!("User-agent: a\n{line}\nUser-agent: b\nDisallow: /");
            let doc = RobotsTxt::parse(&input);
            assert!(doc.rules_for("a").is_allowed("/"));
            assert!(!doc.rules_for("b").is_allowed("/"));
            let rendered = RobotsTxt::parse_strict(&doc.to_string()).unwrap();
            assert!(rendered.rules_for("a").is_allowed("/"));
            assert!(!rendered.rules_for("b").is_allowed("/"));
            RobotsTxt::parse_strict(&input).unwrap_err();
        }
        let input = "Content-Usage: search=n\nUser-agent: a\nContent-Signal: ai-train=no, search=maybe,\nContent-Signal: ai-train=yes";
        assert_eq!(RobotsTxt::parse_strict(input).unwrap_err().line, 3);
        let doc = RobotsTxt::parse(input);
        let rules = doc.rules_for("a");
        assert_eq!(rules.content_usage("/"), None);
        assert_eq!(rules.content_signal("/").unwrap().ai_train, Some(Disallow));
    }

    #[test]
    fn malformed_signal_cannot_shadow_a_restriction() {
        for invalid in ["garbage", "ai-train=maybe", ",,", "=yes", "unknown="] {
            let input = format!(
                "User-agent: *\nContent-Signal: ai-train=no\nContent-Signal: /a/ {invalid}"
            );
            let doc = RobotsTxt::parse(&input);
            assert_eq!(
                doc.rules_for("Bot")
                    .content_signal("/a/x")
                    .unwrap()
                    .ai_train,
                Some(Disallow)
            );
            assert_eq!(RobotsTxt::parse_strict(&doc.to_string()).unwrap(), doc);
        }
    }
}
