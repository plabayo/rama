use std::{convert::Infallible, fmt, str::FromStr, time::Duration};

use super::{Headers, IntoResponse};
use crate::headers::ContentType;
use crate::{Body, Response};
use rama_core::telemetry::tracing;
use rama_net::uri::Uri;
use rama_utils::{
    collections::smallvec::SmallVec,
    macros::{generate_set_and_with, match_ignore_ascii_case_str},
};

mod preferences;
pub use preferences::{ContentSignal, InvalidPreference, RobotsPreference, RobotsPreferenceValue};

/// A typed `robots.txt` payload that can be parsed, inspected, serialized, and returned as a response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RobotsTxt {
    pub groups: Vec<RobotsGroup>,
    pub sitemaps: Vec<String>,
}

impl RobotsTxt {
    /// Create an empty [`RobotsTxt`] document.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            groups: Vec::new(),
            sitemaps: Vec::new(),
        }
    }

    /// Parse a `robots.txt` payload, ignoring malformed or invalid directives.
    #[must_use]
    pub fn parse(input: &str) -> Self {
        Self::parse_inner(input, false)
            .inspect_err(|err| {
                tracing::warn!("unexpected error while parsing input = '{input}; err = {err:?}");
            })
            .unwrap_or_default()
    }

    /// Parse a `robots.txt` payload strictly.
    ///
    /// Unlike [`Self::parse`], this returns an error when a supported directive
    /// is malformed or has an invalid value.
    pub fn parse_strict(input: &str) -> Result<Self, RobotsDirectiveParseError> {
        Self::parse_inner(input, true)
    }

    fn parse_inner(input: &str, strict: bool) -> Result<Self, RobotsDirectiveParseError> {
        let mut robots = Self::new();
        let mut current_group = RobotsGroup::default();
        let mut saw_rule = false;

        for (line_number, raw_line) in input.lines().enumerate() {
            let line_number = line_number + 1;
            let line = strip_comments_and_trim(raw_line)
                .trim_start_matches('\u{feff}')
                .trim_start();
            let Some((directive, value)) = parse_directive(line) else {
                continue;
            };
            // Preferences only have meaning within an agent group, even in strict mode.
            let preference = matches!(directive, Directive::Usage | Directive::Signal);
            if preference && current_group.user_agents.is_empty() {
                continue;
            }
            // A malformed preference still ends a run of agent names.
            if !current_group.user_agents.is_empty()
                && (preference || directive == Directive::Delay)
            {
                saw_rule = true;
            }
            let Some(value) = value else {
                if strict {
                    return Err(RobotsDirectiveParseError::new(
                        line_number,
                        raw_line.trim(),
                        if preference {
                            "invalid content preference"
                        } else {
                            "expected `name: value` directive"
                        },
                    ));
                }
                continue;
            };

            match directive {
                Directive::Agent => {
                    if value.is_empty() {
                        if strict {
                            return Err(RobotsDirectiveParseError::new(
                                line_number,
                                raw_line.trim(),
                                "missing user-agent value",
                            ));
                        }
                        continue;
                    }
                    if current_group.has_directives() || saw_rule {
                        saw_rule = false;
                        robots.groups.push(current_group);
                        current_group = RobotsGroup::default();
                    }
                    current_group.user_agents.push(value.to_owned());
                }
                Directive::Allow => {
                    if !current_group.user_agents.is_empty() {
                        current_group.rules.push(RobotsRule::allow(value));
                    }
                }
                Directive::Disallow => {
                    if !current_group.user_agents.is_empty() {
                        current_group.rules.push(RobotsRule::disallow(value));
                    }
                }
                Directive::Usage | Directive::Signal => {
                    if let Some(rule) = RobotsPreference::parse(directive, value, strict) {
                        current_group.preferences.push(rule);
                    } else if strict {
                        return Err(RobotsDirectiveParseError::new(
                            line_number,
                            raw_line.trim(),
                            "invalid content preference",
                        ));
                    }
                }
                Directive::Delay => {
                    if !current_group.user_agents.is_empty() {
                        let seconds = match value
                            .parse::<f64>()
                            .ok()
                            .and_then(|v| Duration::try_from_secs_f64(v).ok())
                        {
                            Some(seconds) => seconds,
                            None if strict => {
                                return Err(RobotsDirectiveParseError::new(
                                    line_number,
                                    raw_line.trim(),
                                    "invalid crawl-delay value",
                                ));
                            }
                            None => continue,
                        };
                        current_group.crawl_delay = Some(seconds);
                    }
                }
                Directive::Sitemap => {
                    robots.sitemaps.push(value.to_owned());
                }
            }
        }

        if !current_group.is_empty() {
            robots.groups.push(current_group);
        }

        Ok(robots)
    }

    generate_set_and_with! {
        /// Add a group to this `robots.txt` document.
        pub fn group(mut self, group: RobotsGroup) -> Self {
            self.groups.push(group);
            self
        }
    }

    generate_set_and_with! {
        /// Add a sitemap entry to this `robots.txt` document.
        pub fn sitemap(mut self, sitemap: impl Into<String>) -> Self {
            self.sitemaps.push(sitemap.into());
            self
        }
    }

    /// Resolve the effective rules for the given user-agent.
    #[must_use]
    pub fn rules_for(&self, user_agent: &str) -> RobotsClientRules<'_> {
        // A single match is typical. Retain tied groups in source order.
        let mut groups = SmallVec::new();
        let mut best = 0;
        for group in &self.groups {
            if let Some(length) = group.match_len(user_agent) {
                if length > best {
                    best = length;
                    groups.clear();
                }
                if length == best {
                    groups.push(group);
                }
            }
        }

        RobotsClientRules {
            groups,
            sitemaps: &self.sitemaps,
        }
    }

    /// Returns `true` if the given URL is allowed for the user-agent.
    #[must_use]
    pub fn is_url_allowed(&self, user_agent: &str, uri: &Uri) -> bool {
        self.rules_for(user_agent).is_allowed(&uri.request_target())
    }
}

impl FromStr for RobotsTxt {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::parse(s))
    }
}

impl fmt::Display for RobotsTxt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (group_index, group) in self.groups.iter().enumerate() {
            if group_index > 0 {
                writeln!(f)?;
            }
            write!(f, "{group}")?;
        }

        if !self.sitemaps.is_empty() && !self.groups.is_empty() {
            writeln!(f)?;
        }

        for (index, sitemap) in self.sitemaps.iter().enumerate() {
            if index > 0 {
                writeln!(f)?;
            }
            write!(f, "Sitemap: {sitemap}")?;
        }

        Ok(())
    }
}

impl IntoResponse for RobotsTxt {
    fn into_response(self) -> Response {
        (
            Headers::single(ContentType::text_utf8()),
            Body::from(self.to_string()),
        )
            .into_response()
    }
}

/// A user-agent group in a `robots.txt` document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RobotsGroup {
    pub user_agents: Vec<String>,
    pub rules: Vec<RobotsRule>,
    pub crawl_delay: Option<Duration>,
    /// Usage preferences, independent of the access rules.
    pub preferences: Vec<RobotsPreference>,
}

impl RobotsGroup {
    /// Create a group for a single user-agent token.
    #[must_use]
    pub fn new(user_agent: impl Into<String>) -> Self {
        Self {
            user_agents: vec![user_agent.into()],
            rules: Vec::new(),
            crawl_delay: None,
            preferences: Vec::new(),
        }
    }

    generate_set_and_with! {
        /// Add an additional user-agent token to this group.
        pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
            self.user_agents.push(user_agent.into());
            self
        }
    }

    generate_set_and_with! {
        /// Add an `Allow` directive to this group.
        pub fn allow(mut self, path: impl Into<String>) -> Self {
            self.rules.push(RobotsRule::allow(path));
            self
        }
    }

    generate_set_and_with! {
        /// Add a `Disallow` directive to this group.
        pub fn disallow(mut self, path: impl Into<String>) -> Self {
            self.rules.push(RobotsRule::disallow(path));
            self
        }
    }

    generate_set_and_with! {
        /// Set the crawl delay for this group.
        pub fn crawl_delay(mut self, delay: Duration) -> Self {
            self.crawl_delay = Some(delay);
            self
        }
    }

    generate_set_and_with! {
        /// Add a Content-Usage or Content-Signal preference.
        pub fn preference(mut self, preference: RobotsPreference) -> Self {
            self.preferences.push(preference);
            self
        }
    }

    fn is_empty(&self) -> bool {
        self.user_agents.is_empty() && !self.has_directives()
    }

    fn has_directives(&self) -> bool {
        !self.rules.is_empty() || self.crawl_delay.is_some() || !self.preferences.is_empty()
    }

    fn match_len(&self, user_agent: &str) -> Option<usize> {
        self.user_agents
            .iter()
            .filter_map(|agent| agent_match_len(agent, user_agent))
            .max()
    }
}

impl fmt::Display for RobotsGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for user_agent in &self.user_agents {
            writeln!(f, "User-agent: {user_agent}")?;
        }
        // Blank lines cannot separate two agent runs. An empty path
        // matches nothing and keeps the following group's rules isolated.
        if !self.user_agents.is_empty() && !self.has_directives() {
            writeln!(f, "Disallow:")?;
        }
        for rule in &self.rules {
            writeln!(f, "{rule}")?;
        }
        for preference in &self.preferences {
            writeln!(f, "{preference}")?;
        }
        if let Some(delay) = self.crawl_delay {
            write!(f, "Crawl-delay: {}", format_duration(delay))?;
        }
        Ok(())
    }
}

/// A single allow/disallow rule from a `robots.txt` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RobotsRule {
    pub kind: RobotsRuleKind,
    pub path: String,
}

impl RobotsRule {
    /// Create an `Allow` rule.
    #[must_use]
    pub fn allow(path: impl Into<String>) -> Self {
        Self {
            kind: RobotsRuleKind::Allow,
            path: path.into(),
        }
    }

    /// Create a `Disallow` rule.
    #[must_use]
    pub fn disallow(path: impl Into<String>) -> Self {
        Self {
            kind: RobotsRuleKind::Disallow,
            path: path.into(),
        }
    }

    /// Returns `true` if this rule matches the provided path.
    #[must_use]
    pub fn matches(&self, path: &str) -> bool {
        !self.path.is_empty() && robots_path_matches(&self.path, path)
    }

    fn match_len(&self) -> usize {
        self.path.len()
    }
}

impl fmt::Display for RobotsRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.path)
    }
}

/// The kind of a robots rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RobotsRuleKind {
    Allow,
    Disallow,
}

impl fmt::Display for RobotsRuleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow => f.write_str("Allow"),
            Self::Disallow => f.write_str("Disallow"),
        }
    }
}

/// The effective rules for a specific user-agent.
#[derive(Debug, Clone)]
pub struct RobotsClientRules<'a> {
    groups: SmallVec<&'a RobotsGroup, 2>,
    sitemaps: &'a [String],
}

impl<'a> RobotsClientRules<'a> {
    /// The matching groups used to compute these effective rules.
    #[must_use]
    pub fn groups(&self) -> &[&'a RobotsGroup] {
        &self.groups
    }

    /// The declared sitemap URLs.
    #[must_use]
    pub fn sitemaps(&self) -> &'a [String] {
        self.sitemaps
    }

    /// Returns the first matching crawl-delay, if present.
    #[must_use]
    pub fn crawl_delay(&self) -> Option<Duration> {
        self.groups.iter().find_map(|group| group.crawl_delay)
    }

    /// Returns `true` if the given path is allowed.
    ///
    /// Longest matching rule wins. If there is a tie, `Allow` wins over `Disallow`.
    #[must_use]
    pub fn is_allowed(&self, path: &str) -> bool {
        let mut best_rule: Option<&RobotsRule> = None;

        for group in &self.groups {
            for rule in &group.rules {
                if !rule.matches(path) {
                    continue;
                }

                match best_rule {
                    Some(best) if best.match_len() > rule.match_len() => {}
                    Some(best)
                        if best.match_len() == rule.match_len()
                            && best.kind == RobotsRuleKind::Allow => {}
                    _ => best_rule = Some(rule),
                }
            }
        }

        !matches!(
            best_rule,
            Some(RobotsRule {
                kind: RobotsRuleKind::Disallow,
                ..
            })
        )
    }
}

/// Parse error returned for invalid supported `robots.txt` directives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RobotsDirectiveParseError {
    pub line: usize,
    pub directive: String,
    pub reason: &'static str,
}

impl RobotsDirectiveParseError {
    fn new(line: usize, directive: impl Into<String>, reason: &'static str) -> Self {
        Self {
            line,
            directive: directive.into(),
            reason,
        }
    }
}

impl fmt::Display for RobotsDirectiveParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "failed to parse robots.txt directive on line {} (`{}`): {}",
            self.line, self.directive, self.reason
        )
    }
}

impl std::error::Error for RobotsDirectiveParseError {}

fn agent_match_len(agent: &str, user_agent: &str) -> Option<usize> {
    let agent = agent.trim();

    if agent.is_empty() {
        None
    } else if agent.starts_with('*') && agent[1..].trim().is_empty() {
        Some(0)
    } else if user_agent_tokens(user_agent).any(|token| token.eq_ignore_ascii_case(agent)) {
        Some(agent.len())
    } else {
        None
    }
}

fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs_f64();

    if seconds.fract() == 0.0 {
        duration.as_secs().to_string()
    } else {
        let mut value = seconds.to_string();
        while value.contains('.') && value.ends_with('0') {
            value.pop();
        }
        value
    }
}

fn robots_path_matches(pattern: &str, path: &str) -> bool {
    let anchored = pattern.ends_with('$');
    let pattern = if anchored {
        &pattern[..pattern.len().saturating_sub(1)]
    } else {
        pattern
    };

    wildcard_match(pattern.as_bytes(), path.as_bytes(), anchored)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Directive {
    Agent,
    Allow,
    Disallow,
    Delay,
    Sitemap,
    Usage,
    Signal,
}

/// Borrow both parts. A missing value distinguishes a malformed supported
/// directive from one we do not understand. Never guess a preference.
fn parse_directive(line: &str) -> Option<(Directive, Option<&str>)> {
    if let Some((key, value)) = line.split_once(':')
        && let Some(directive) = directive_name(key.trim_end())
    {
        return Some((directive, Some(value.trim_start())));
    }
    // A colon may belong to a value, e.g. a sitemap's URL. Recognize
    // malformed preferences too so they still separate agent groups.
    let (key, value) = line.split_once([' ', '\t']).unwrap_or((line, ""));
    let directive = directive_name(key)?;
    let value = value.trim_start();
    let valid = !matches!(directive, Directive::Usage | Directive::Signal)
        && !value.is_empty()
        && !value.contains([' ', '\t']);
    Some((directive, valid.then_some(value)))
}

fn directive_name(key: &str) -> Option<Directive> {
    let directive = match_ignore_ascii_case_str! {
        match (key) {
            "user-agent" | "useragent" | "user agent" => Directive::Agent,
            "allow" => Directive::Allow,
            "disallow" | "dissallow" | "dissalow" | "disalow" | "diasllow" | "disallaw" => Directive::Disallow,
            "crawl-delay" => Directive::Delay,
            "sitemap" | "site-map" => Directive::Sitemap,
            "content-usage" => Directive::Usage,
            "content-signal" => Directive::Signal,
            _ => return None,
        }
    };
    Some(directive)
}

fn strip_comments_and_trim(line: &str) -> &str {
    line.split_once('#')
        .map(|(line, _)| line)
        .unwrap_or(line)
        .trim()
}

fn user_agent_tokens(user_agent: &str) -> impl Iterator<Item = &str> {
    user_agent
        .split(|c: char| !(c.is_ascii_alphabetic() || c == '-' || c == '_'))
        .filter(|token| !token.is_empty())
}

fn wildcard_match(pattern: &[u8], text: &[u8], anchored: bool) -> bool {
    // Keep only the most recent star. Long untrusted directives must not
    // grow the stack or recursively enumerate every split between stars.
    let (mut i, mut j) = (0, 0);
    let mut star = None;
    while j < text.len() {
        match pattern.get(i) {
            None if !anchored => return true,
            Some(b'*') => {
                i += 1;
                star = Some((i, j));
            }
            Some(&byte) if byte == text[j] => {
                i += 1;
                j += 1;
            }
            _ => {
                let Some((resume, offset)) = &mut star else {
                    return false;
                };
                *offset += 1;
                i = *resume;
                j = *offset;
            }
        }
    }
    pattern[i..].iter().all(|&b| b == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{header, headers::UsagePreference::Disallow};

    #[test]
    fn parse_and_render_robots_txt() {
        let robots = RobotsTxt::parse(
            r#"
            # comment
            User-agent: Googlebot
            Allow: /public/
            Disallow: /private/
            Crawl-delay: 1.5

            User-agent: *
            Disallow: /tmp/

            Sitemap: https://example.com/sitemap.xml
            "#,
        );

        assert_eq!(robots.groups.len(), 2);
        assert_eq!(robots.sitemaps, ["https://example.com/sitemap.xml"]);
        assert_eq!(
            robots.groups[0].crawl_delay,
            Some(Duration::from_secs_f64(1.5))
        );

        let rendered = robots.to_string();
        assert!(rendered.contains("User-agent: Googlebot"));
        assert!(rendered.contains("Allow: /public/"));
        assert!(rendered.contains("Disallow: /tmp/"));
        assert!(rendered.contains("Sitemap: https://example.com/sitemap.xml"));
    }

    #[test]
    fn mixed_case_directives_and_tied_groups_preserve_order_and_path_case() {
        let doc = RobotsTxt::parse_strict(
            "User-Agent: *\nDisallow: /\nuSeR-aGeNt: Agent\nAlLoW: /\n\
             CoNtEnT-SiGnAl: AI-tRaIn=No\nUSERAGENT: AGENT\nDisaLlow: /Private\n\
             user agent: agent\nCONTENT-USAGE: train-ai=n\n",
        )
        .unwrap();
        let rules = doc.rules_for("aGeNt");
        assert_eq!(rules.groups().len(), 3);
        assert!(rules.is_allowed("/private"));
        assert!(!rules.is_allowed("/Private"));
        assert_eq!(rules.content_usage("/").unwrap().train_ai, Some(Disallow));
        assert_eq!(rules.content_signal("/").unwrap().ai_train, Some(Disallow));
        RobotsTxt::parse_strict("User-agent: *\nCONTENT-USAGE: Train-AI=n").unwrap_err();
    }

    #[test]
    fn missing_separators_and_colons_in_values() {
        for line in [
            "User-agent ",
            "Allow",
            "Sitemap",
            "Crawl-delay",
            "\u{feff}Disallow a b",
        ] {
            assert_eq!(RobotsTxt::parse_strict(line).unwrap_err().line, 1);
        }
        let doc = RobotsTxt::parse_strict(
            "Content-Usage train-ai=n\nContent-Signal ai-train=no\n\
             Sitemap https://example.com/sitemap.xml\nUser-agent: *\nAllow: /",
        )
        .unwrap();
        assert_eq!(doc.sitemaps, ["https://example.com/sitemap.xml"]);
        assert!(doc.groups[0].preferences.is_empty());
    }

    #[test]
    fn parse_is_lossy_for_invalid_directives() {
        let robots = RobotsTxt::parse(
            r#"
            User-agent: *
            Crawl-delay: nope
            Disallow: /private/
            this is not a directive
            Sitemap: https://example.com/sitemap.xml
            "#,
        );

        assert_eq!(robots.groups.len(), 1);
        assert_eq!(robots.groups[0].crawl_delay, None);
        assert_eq!(
            robots.groups[0].rules,
            vec![RobotsRule::disallow("/private/")]
        );
        assert_eq!(robots.sitemaps, ["https://example.com/sitemap.xml"]);
    }

    #[test]
    fn parse_accepts_common_real_world_variants() {
        let robots = RobotsTxt::parse(
            "\u{feff}Useragent: FooBot\n\
             Disalow /tmp\n\
             Site-map: https://example.com/sitemap.xml\n",
        );

        assert_eq!(robots.groups.len(), 1);
        assert_eq!(robots.groups[0].user_agents, ["FooBot"]);
        assert_eq!(robots.groups[0].rules, vec![RobotsRule::disallow("/tmp")]);
        assert_eq!(robots.sitemaps, ["https://example.com/sitemap.xml"]);
    }

    #[test]
    fn parse_strict_errors_on_invalid_supported_directive() {
        let err = RobotsTxt::parse_strict("User-agent: *\nCrawl-delay: nope\n").unwrap_err();

        assert!(err.line >= 1);
        assert_eq!(err.reason, "invalid crawl-delay value");
    }

    #[test]
    fn parse_strict_ignores_unknown_malformed_lines() {
        let robots =
            RobotsTxt::parse_strict("not a directive\nUser-agent: *\nDisallow: /tmp\n").unwrap();

        assert_eq!(robots.groups.len(), 1);
        assert_eq!(robots.groups[0].rules, vec![RobotsRule::disallow("/tmp")]);
    }

    #[test]
    fn parse_strict_errors_on_malformed_supported_directive() {
        let err = RobotsTxt::parse_strict("User-agent:\nDisallow: /tmp\n").unwrap_err();

        assert_eq!(err.line, 1);
        assert_eq!(err.reason, "missing user-agent value");
    }

    #[test]
    fn client_rules_pick_most_specific_user_agent_and_rule() {
        let robots = RobotsTxt::new()
            .with_group(
                RobotsGroup::new("*")
                    .with_disallow("/private/")
                    .with_allow("/private/public/"),
            )
            .with_group(RobotsGroup::new("googlebot").with_disallow("/search"))
            .with_group(RobotsGroup::new("googlebot-news").with_allow("/search/news"));

        let googlebot_news =
            robots.rules_for("Mozilla/5.0 (compatible; Googlebot-News/1.0; +https://example.com)");
        assert!(googlebot_news.is_allowed("/search/news"));
        assert!(googlebot_news.is_allowed("/search"));

        let generic = robots.rules_for("SomeBot");
        assert!(generic.is_allowed("/private/public/page"));
        assert!(!generic.is_allowed("/private/page"));
        assert!(generic.is_allowed("/elsewhere"));
    }

    #[test]
    fn client_rules_merge_groups_with_equal_user_agent_specificity() {
        let robots = RobotsTxt::new()
            .with_group(RobotsGroup::new("googlebot").with_disallow("/search"))
            .with_group(RobotsGroup::new("googlebot").with_allow("/search/public"));

        let rules = robots.rules_for("Googlebot");
        assert!(!rules.is_allowed("/search"));
        assert!(rules.is_allowed("/search/public"));
    }

    #[test]
    fn robots_rule_supports_wildcards_and_end_anchors() {
        let robots = RobotsTxt::new().with_group(
            RobotsGroup::new("*")
                .with_disallow("/*.php$")
                .with_allow("/public/*.php$"),
        );

        let rules = robots.rules_for("test-bot");
        assert!(!rules.is_allowed("/index.php"));
        assert!(rules.is_allowed("/index.php/extra"));
        assert!(rules.is_allowed("/public/index.php"));
    }

    #[test]
    fn robots_txt_into_response_sets_text_content_type() {
        let response = RobotsTxt::new()
            .with_group(RobotsGroup::new("*").with_disallow("/private"))
            .into_response();

        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
    }

    #[test]
    fn parse_real_world_github_excerpt() {
        let robots = RobotsTxt::parse(
            r#"
# If you would like to crawl GitHub contact us via https://support.github.com?tags=dotcom-robots
User-agent: bingbot
Disallow: /account-login
Disallow: */tarball/
Disallow: /copilot/

User-agent: baidu
crawl-delay: 1

User-agent: *
Disallow: /*/*/pulse
Disallow: /*/commits/*?author
Disallow: /*.git$
Disallow: /search$
Disallow: /*q=
Allow: /*?tab=achievements&achievement=*
Disallow: /copilot/
"#,
        );

        assert_eq!(robots.groups.len(), 3);
        assert_eq!(robots.groups[0].user_agents, ["bingbot"]);
        assert_eq!(robots.groups[1].user_agents, ["baidu"]);
        assert_eq!(robots.groups[1].crawl_delay, Some(Duration::from_secs(1)));

        let baidu = robots.rules_for("baidu");
        assert_eq!(baidu.crawl_delay(), Some(Duration::from_secs(1)));

        let generic = robots.rules_for("some crawler");
        assert!(!generic.is_allowed("/owner/repo/pulse"));
        assert!(!generic.is_allowed("/repo.git"));
        assert!(!generic.is_allowed("/search"));
        assert!(!generic.is_allowed("/search?q=rust"));
        assert!(generic.is_allowed("/user?tab=achievements&achievement=pair-extraordinaire"));
        assert!(!generic.is_allowed("/copilot/"));
    }

    #[test]
    fn url_matching_extracts_path_and_query_like_google_parser() {
        let robots = RobotsTxt::new().with_group(
            RobotsGroup::new("*")
                .with_disallow("/search$")
                .with_disallow("/*q="),
        );

        assert!(!robots.is_url_allowed("SomeBot", &Uri::from_static("https://example.com/search")));
        assert!(robots.is_url_allowed(
            "SomeBot",
            &Uri::from_static("https://example.com/search/results")
        ));
        assert!(
            !robots.is_url_allowed("SomeBot", &Uri::from_static("https://example.com/?q=test"))
        );
    }

    #[test]
    fn user_agent_matching_checks_all_product_tokens() {
        let tokens = user_agent_tokens("Mozilla/5.0 (compatible; Googlebot_2.1; ExampleBot)")
            .collect::<Vec<_>>();

        assert_eq!(
            tokens,
            vec!["Mozilla", "compatible", "Googlebot_", "ExampleBot"]
        );
        assert_eq!(
            agent_match_len("Googlebot_", "Mozilla/5.0 (compatible; Googlebot_2.1)"),
            Some(10)
        );
        assert_eq!(
            agent_match_len(
                "ExampleBot",
                "Mozilla/5.0 (compatible; Googlebot_2.1; ExampleBot)"
            ),
            Some(10)
        );
        assert_eq!(agent_match_len("Google", "Mozilla/5.0 Google"), Some(6));
        assert_eq!(agent_match_len("Bingbot", "Mozilla/5.0 Google"), None);
    }
}
