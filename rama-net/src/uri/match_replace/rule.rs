use std::{borrow::Cow, fmt, io::Write as _};

use super::{Pattern, TryIntoPattern, TryIntoUriFmt, UriMatchError, fmt::UriFormatter};
use crate::uri::Uri;

use rama_core::{error::BoxError, telemetry::tracing};
use rama_utils::macros::generate_set_and_with;
use rama_utils::thirdparty::wildcard::Wildcard;

use serde::{Deserialize, Serialize, de::Error as _, ser::Error as _};

#[derive(Clone)]
/// A rule that matches a [`Uri`] against a simple wildcard pattern and, if it
/// matches, produces a new [`Uri`] using a capture-aware formatter.
///
/// The pattern is a glob over the URI text, unrelated to [`PathPattern`] and
/// [`UriTemplate`]; see the [`uri` module](crate::uri#patterns-and-templates).
///
/// # Pattern syntax
///
/// The **pattern** is a literal byte string with `*` wildcards:
///
/// - `*` matches any (possibly empty) sequence of bytes.
/// - Matching is **ASCII case-insensitive**.
/// - The pattern is matched against the **entire** textual `Uri`
///   (for example `"https://a/b\\?c"`), not just a path segment.
/// - Notice in the previous example that `?` is escaped
///   as the `?` character by itself means a match of any 'single'
///   character which is contrary to `*` that matches any "multiple" characters
/// - Each `*` produces a **1-based capture** `$1`, `$2`, … that can be
///   referenced from the formatter.
///
/// Examples:
///
/// - `"http://*"` matches any `http` URI, capturing everything after the scheme
///   and `//` into `$1`.
/// - `"https://*/docs/*"` captures the host (and optional port) into `$1` and
///   the tail after `/docs/` into `$2`.
///
/// # Formatter syntax
///
/// The **formatter** is a byte template that may contain **captures** `$N` with
/// `N` in `1..=16`. Captures are 1-based: `$1` inserts the first pattern
/// wildcard, `$2` the second, and so on.
///
/// - `$0` is not accepted, and neither is anything beyond `$16`.
/// - Missing captures are inserted as an empty string. For example, if the
///   pattern has one `*` and the formatter uses `$2`, nothing is inserted for
///   `$2`.
/// - The formatter may contain at most one `?` character. If more than
///   one `?` is present, construction fails (see **Errors**).
///
/// # Examples
///
/// Upgrade `http` to `https`:
///
/// ```rust
/// # use core::str::FromStr;
/// # use std::borrow::Cow;
/// # use rama_net::uri::Uri;
/// # use rama_net::uri::{UriMatchReplace, UriMatchReplaceRule};
/// let rule = UriMatchReplaceRule::try_new("http://*", "https://$1").unwrap();
///
/// let input = Uri::from_static("http://example.com/x?y=1");
/// let out = rule.match_replace_uri(Cow::Owned(input)).unwrap();
/// assert_eq!(out.to_string(), "https://example.com/x?y=1");
///
/// // Non-matching scheme
/// let https_in = Uri::from_static("https://example.com");
/// assert!(rule.match_replace_uri(Cow::Owned(https_in)).is_err());
/// ```
///
/// Reorder two captures:
///
/// ```rust
/// # use core::str::FromStr;
/// # use std::borrow::Cow;
/// # use rama_net::uri::Uri;
/// # use rama_net::uri::{UriMatchReplace, UriMatchReplaceRule};
/// let rule = UriMatchReplaceRule::try_new(
///     "https://*/docs/*",
///     "https://$1/knowledge/$2"
/// ).unwrap();
///
/// let input = Uri::from_static("https://a.example.com/docs/rust");
/// let out = rule.match_replace_uri(Cow::Owned(input)).unwrap();
/// assert_eq!(out.to_string(), "https://a.example.com/knowledge/rust");
/// ```
///
/// # Edge cases and behavior
///
/// - **Empty matches**: each `*` can match an empty span. This is often useful
///   at path boundaries like `"/*/end"`.
/// - **Missing indices**: using `$N` where `N` exceeds the number of pattern
///   wildcards inserts nothing, the rest of the formatter is preserved.
/// - **Multiple `?` in formatter**: invalid. The formatter accepts at most one
///   `?`. See **Errors**.
/// - **Invalid formatter escapes**: the formatter does not interpret percent
///   escapes or special encodings. It is a raw byte template plus `$N` slots.
/// - **Query handling**: the query is part of the matched text only when the
///   pattern contains an escaped `\?` or ends on `*`, or the formatter contains
///   a `?`; [`with_include_query_overwrite`](Self::with_include_query_overwrite)
///   adjusts this. If your formatter includes a `?`, include the query part you
///   want, for example `"…?$1"` if your pattern captured it.
///
/// # Serialization
///
/// Human-readable formats preserve explicit query overrides. Other formats
/// keep the original two fields (`pattern` and `template`). Serialization
/// fails if the query setting cannot be inferred from those fields.
///
/// # Errors
///
/// `try_new` can fail when:
///
/// - The formatter contains **more than one `?`**.
/// - A capture token in the formatter is malformed: not a `$` followed by
///   1 or 2 digits forming an index in `1..=16`, or the total potential
///   formatted length would exceed the configured maximum (see `UriFormatter`).
///
/// [`match_replace_uri`] never panics; it returns:
///
/// - `Ok` with the new [`Uri`] when the input matches and the formatted bytes
///   parse as a valid [`Uri`].
/// - [`UriMatchError::NoMatch`] with the input when it does not match the
///   pattern **or** the formatted bytes cannot be parsed as a [`Uri`].
///
/// [`match_replace_uri`]: super::UriMatchReplace::match_replace_uri
/// [`UriMatchError::NoMatch`]: super::UriMatchError::NoMatch
/// [`PathPattern`]: crate::uri::PathPattern
/// [`UriTemplate`]: crate::uri::UriTemplate
pub struct UriMatchReplaceRule {
    ptn: Wildcard<'static>,
    fmt: UriFormatter,
    ptn_include_query: bool,
    include_query_overwrite: bool,
}

impl fmt::Debug for UriMatchReplaceRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("UriMatchReplaceRule");
        if let Ok(s) = core::str::from_utf8(self.ptn.pattern()) {
            d.field("ptn", &s);
        } else {
            d.field("ptn", &"<[u8]>");
        };
        d.field("fmt", &self.fmt)
            .field("ptn_include_query", &self.ptn_include_query)
            .field("include_query_overwrite", &self.include_query_overwrite)
            .finish()
    }
}

fn default_query_overwrite(ptn: &Wildcard<'_>, includes_query: bool) -> bool {
    !includes_query && ptn.pattern().last() == Some(&b'*')
}

impl Serialize for UriMatchReplaceRule {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(Serialize)]
        #[serde(rename = "Presentation")]
        struct Legacy<'a> {
            pattern: &'a str,
            template: &'a str,
        }

        #[derive(Serialize)]
        struct Presentation<'a> {
            pattern: &'a str,
            template: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            include_query_overwrite: Option<bool>,
        }

        let pattern = core::str::from_utf8(self.ptn.pattern()).map_err(S::Error::custom)?;
        let template = core::str::from_utf8(self.fmt.template()).map_err(S::Error::custom)?;
        let inferred = default_query_overwrite(&self.ptn, self.ptn_include_query);
        if serializer.is_human_readable() {
            Presentation {
                pattern,
                template,
                include_query_overwrite: (self.include_query_overwrite != inferred)
                    .then_some(self.include_query_overwrite),
            }
            .serialize(serializer)
        } else {
            // Positional formats cannot distinguish an old two-field sequence
            // from a truncated new one. Keep the old representation and fail
            // explicitly when an override cannot be represented in it.
            if self.include_query_overwrite != inferred {
                return Err(S::Error::custom(
                    "URI rewrite query override requires a human-readable serializer",
                ));
            }
            Legacy { pattern, template }.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for UriMatchReplaceRule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename = "Presentation")]
        struct Legacy {
            pattern: String,
            template: String,
        }

        #[derive(Deserialize)]
        struct Presentation {
            pattern: String,
            template: String,
            include_query_overwrite: Option<bool>,
        }

        let (pattern, template, include_query_overwrite) = if deserializer.is_human_readable() {
            let presentation = Presentation::deserialize(deserializer)?;
            (
                presentation.pattern,
                presentation.template,
                presentation.include_query_overwrite,
            )
        } else {
            let legacy = Legacy::deserialize(deserializer)?;
            (legacy.pattern, legacy.template, None)
        };
        let mut rule = Self::try_new(pattern, template).map_err(D::Error::custom)?;
        if let Some(value) = include_query_overwrite {
            rule.include_query_overwrite = value;
        }
        Ok(rule)
    }
}

impl UriMatchReplaceRule {
    #[inline]
    #[must_use]
    /// A convenience constructor that creates a rule which upgrades
    /// any `http://…` URI to `https://…` while preserving everything
    /// after the scheme.
    ///
    /// Note in case this is the only `rule` (within its group) that you need
    /// you might want to use [`super::UriMatchReplaceScheme::http_to_https`]
    /// instead as it is more efficient.
    ///
    /// Equivalent to:
    ///
    /// ```rust
    /// # use rama_net::uri::UriMatchReplaceRule;
    /// let rule = UriMatchReplaceRule::try_new("http://*", "https://$1").unwrap();
    /// ```
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use core::str::FromStr;
    /// # use std::borrow::Cow;
    /// # use rama_net::uri::Uri;
    /// # use rama_net::uri::{UriMatchReplace, UriMatchReplaceRule};
    /// let rule = UriMatchReplaceRule::http_to_https();
    /// let out = rule.match_replace_uri(Cow::Owned(Uri::from_static("http://a/b?x=1"))).unwrap();
    /// assert_eq!(out.to_string(), "https://a/b?x=1");
    /// ```
    pub fn http_to_https() -> Self {
        #[expect(
            clippy::expect_used,
            reason = "this is a valid static pattern which is verified to not fail in doc+unit tests"
        )]
        Self::try_new("http://*", "https://$1").expect("to be always valid")
    }

    /// Attempts to create a new [`UriMatchReplaceRule`].
    ///
    /// - `ptn` is converted to a wildcard pattern where `*` captures arbitrary
    ///   byte sequences. Each `*` becomes `$1`, `$2`, … in the formatter.
    /// - `fmt` is converted to a `UriFormatter` where `$N` inserts the `N`-th
    ///   pattern capture; `$0` is rejected.
    ///
    /// See the type-level docs ([`UriMatchReplaceRule`])
    /// for details on syntax, edge cases, and errors.
    pub fn try_new(ptn: impl TryIntoPattern, fmt: impl TryIntoUriFmt) -> Result<Self, BoxError> {
        let Pattern {
            wildcard: ptn,
            include_query: ptn_include_query,
        } = ptn.try_into_wildcard()?;
        let fmt = fmt.try_into_fmt()?;
        // assume by default that ending on `*` for a pattern without `?`
        // means we should include query, but you can overwrite this to
        // anyway not include it.
        let include_query_overwrite = default_query_overwrite(&ptn, ptn_include_query);
        Ok(Self {
            ptn,
            fmt,
            ptn_include_query,
            include_query_overwrite,
        })
    }

    generate_set_and_with! {
        /// Includes the query parameter in original Uri for this rule,
        /// even if pattern or formatter does not request it.
        pub fn include_query_overwrite(mut self, include_query: bool) -> Self {
            self.include_query_overwrite = include_query;
            self
        }
    }

    pub(super) fn include_query(&self) -> bool {
        self.include_query_overwrite || self.ptn_include_query || self.fmt.include_query()
    }

    pub(super) fn try_match_replace_uri_slice(&self, b: &[u8]) -> Option<Uri> {
        self.ptn
            .captures(b)
            .and_then(|captures| self.fmt.fmt_uri(captures.as_ref()).inspect_err(|err| {
                tracing::debug!("unexpected error while formatting matched uri bytes: {err}; ignore as None (~ no match)");
            }).ok())
    }
}

impl super::UriMatchReplace for UriMatchReplaceRule {
    #[inline]
    fn match_replace_uri<'a>(&self, uri: Cow<'a, Uri>) -> Result<Cow<'a, Uri>, UriMatchError<'a>> {
        let v = uri_to_small_vec(uri.as_ref(), self.include_query());
        match self.try_match_replace_uri_slice(&v) {
            Some(new_uri) => Ok(Cow::Owned(new_uri)),
            None => Err(UriMatchError::NoMatch(uri)),
        }
    }
}

#[inline]
pub(super) fn uri_to_small_vec(uri: &Uri, include_query: bool) -> super::SmallUriStr {
    let mut output = super::SmallUriStr::new();
    uri_to_small_vec_with_buffer(uri, include_query, &mut output);
    output
}

pub(super) fn uri_to_small_vec_with_buffer(
    uri: &Uri,
    include_query: bool,
    output: &mut super::SmallUriStr,
) {
    let query = if include_query {
        uri.query_or_empty()
    } else {
        Cow::Borrowed("")
    };

    output.clear();

    let path = uri.path_ref_or_root().trimmed_slashes().as_encoded_str();

    if let Some(authority) = uri.authority() {
        _ = write!(
            output,
            "{}://{authority}{}{path}{}{query}",
            uri.scheme_str().unwrap_or("http"),
            if path.as_ref().is_empty() { "" } else { "/" },
            if query.is_empty() { "" } else { "?" },
        );
    } else {
        _ = write!(
            output,
            "{}{path}{}{query}",
            if path.is_empty() { "" } else { "/" },
            if query.is_empty() { "" } else { "?" },
        );
    }
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use super::*;
    use crate::uri::UriMatchReplace as _;

    // ---------- helpers ----------

    fn rule(ptn: &'static str, fmt: &'static str) -> UriMatchReplaceRule {
        UriMatchReplaceRule::try_new(ptn, fmt)
            .unwrap_or_else(|_| panic!("valid rule expected for ptn={ptn:?}, fmt={fmt:?}"))
    }

    fn uri(s: &str) -> Uri {
        Uri::from_str(s).unwrap_or_else(|_| panic!("valid URI expected: {s:?}"))
    }

    fn match_replace_uri_to_test_option_str(
        result: Result<Cow<'_, Uri>, UriMatchError<'_>>,
    ) -> Option<String> {
        match result {
            Ok(uri) => Some(uri.to_string()),
            Err(UriMatchError::NoMatch(_)) => None,
            Err(UriMatchError::Unexpected(err)) => {
                panic!("unexpected match replace uri error: {err}")
            }
        }
    }

    fn apply(rule: &UriMatchReplaceRule, input: &str) -> Option<String> {
        match_replace_uri_to_test_option_str(rule.match_replace_uri(Cow::Owned(uri(input)))).map(
            |s| {
                s.trim_end_matches('/') // *sigh* hyperium http crate adds trailers by default
                    .to_owned()
                    .replace("/?", "?")
            },
        )
    }

    #[test]
    fn uri_to_small_vec_uses_typed_path_trimming_and_preserves_encoding() {
        let out = uri_to_small_vec(&uri("http://example.com//a%2Fb///?q=1"), true);
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "http://example.com/a%2Fb?q=1"
        );

        let out = uri_to_small_vec(&uri("/a%2Fb///?q=1"), true);
        assert_eq!(core::str::from_utf8(&out).unwrap(), "/a%2Fb?q=1");

        let out = uri_to_small_vec(&uri("http://example.com///"), false);
        assert_eq!(core::str::from_utf8(&out).unwrap(), "http://example.com");
    }

    // ---------- main cases ----------

    #[test]
    fn scheme_upgrade_single_wildcard() {
        // Pattern captures everything after the literal prefix, one based index in formatter
        let r = rule("http://*", "https://$1");

        let cases = [
            ("http://a.com", Some("https://a.com")),
            ("http://example.com", Some("https://example.com")),
            (
                "http://example.com/x?y=1",
                Some("https://example.com/x?y=1"),
            ),
            ("https://example.com", None), // does not match, scheme is already https
            ("ftp://example.com", None),
        ];

        for (input, want) in cases {
            let got = apply(&r, input);
            let want = want.map(|s| s.to_owned());
            assert_eq!(got, want, "input: {input}");
        }
    }

    #[test]
    fn multiple_wildcards_and_reordering() {
        // Two wildcards. Reorder them in the formatter.
        let r = rule("https://*/docs/*", "https://$1/knowledge/$2");

        let cases = [
            (
                "https://a.example.com/docs/rust",
                Some("https://a.example.com/knowledge/rust"),
            ),
            (
                "https://host/docs/part/leaf",
                Some("https://host/knowledge/part/leaf"),
            ),
            ("https://host/other/part", None), // missing literal segment "docs"
            ("http://host/docs/x", None),      // scheme mismatch
        ];

        for (input, want) in cases {
            let got = apply(&r, input);
            let want = want.map(|s| s.to_owned());
            assert_eq!(got, want, "input: {input}");
        }
    }

    #[test]
    fn empty_capture_allowed() {
        // Star may capture empty
        let r = rule("https://example.com/*/end", "https://example.com/$1/end");

        let cases = [
            ("https://example.com//end", None), // empty middle
            (
                "https://example.com/x/end",
                Some("https://example.com/x/end"),
            ),
            (
                "https://example.com/xx/end",
                Some("https://example.com/xx/end"),
            ),
            ("https://example.com/x/end/extra", None),
        ];

        for (input, want) in cases {
            let got = apply(&r, input);
            let want = want.map(|s| s.to_owned());
            assert_eq!(got, want, "input: {input}");
        }
    }

    #[test]
    fn identity_with_star_only_and_missing_indices() {
        // Pattern with one capture, formatter uses $2 then $1
        // $2 is missing so it inserts empty, then $1 provides the content
        let r = rule("*", "$2$1");

        let cases = [
            ("https://x/y", Some("https://x/y")),
            ("http://a/b?c#frag", Some("http://a/b?c")), // fragments are dropped because of uri module restrictions
        ];
        for (input, want) in cases {
            let got = apply(&r, input);
            let want = want.map(|s| s.to_owned());
            assert_eq!(got, want, "input: {input}");
        }
    }

    #[test]
    fn query_capture_and_preservation() {
        // Capture everything after the literal query prefix and keep it as is
        let r = rule("https://example.com/search\\?*", "https://example.com/s?$1");

        let cases = [
            (
                "https://example.com/search?q=hi&x=1",
                Some("https://example.com/s?q=hi&x=1"),
            ),
            ("https://example.com/search?", None),
            (
                "https://example.com/SEARCH?q=hi",
                Some("https://example.com/s?q=hi"),
            ), // search is not case sensitive
        ];

        for (input, want) in cases {
            let got = apply(&r, input);
            let want = want.map(|s| s.to_owned());
            assert_eq!(got, want, "input: {input}");
        }
    }

    // ---------- tiny deterministic fuzz ----------

    #[test]
    fn tiny_fuzz_http_to_https_never_panics_and_preserves_tail() {
        // Rule upgrades http to https and keeps the rest as a single capture
        let r = UriMatchReplaceRule::http_to_https();

        let hosts = ["a.com", "b.org", "x.y"];
        let paths = ["", "/p", "/p/q"];
        let queries = ["", "?k=v", "?x=1&y=2"];

        for h in hosts {
            for p in paths {
                for q in queries {
                    let input = format!("http://{h}{p}{q}");
                    let got = apply(&r, &input).expect("match expected for http input");
                    // reference expectation: flip scheme and keep tail
                    let expected = format!("https://{h}{p}{q}");
                    assert_eq!(got, expected, "input: {input}");
                }
            }
        }

        // Confirm non matches remain None
        let https_inputs = ["https://a.com", "https://a.com/p?q=1", "https://x.y/p/q"];
        for input in https_inputs {
            assert_eq!(apply(&r, input), None, "should not match: {input}");
        }
    }

    //------------------- deserialize / serialize tests --------------------------

    #[test]
    fn deserialize_uri_match_replace_rule() {
        for (raw_json_input, uri_input, expected_output) in [
            (
                r##"{"pattern":"http://*","template":"https://$1"}"##,
                "http://example.com?foo=bar",
                Some("https://example.com?foo=bar"),
            ),
            (
                r##"{"pattern":"http://example.org/*","template":"http://example.com/$1"}"##,
                "http://example.org/foo?q=v",
                Some("http://example.com/foo?q=v"),
            ),
        ] {
            let rule: UriMatchReplaceRule = serde_json::from_str(raw_json_input).unwrap();
            assert_eq!(
                match_replace_uri_to_test_option_str(
                    rule.match_replace_uri(Cow::Owned(Uri::from_static(uri_input)))
                )
                .map(|s| s.replace("/?", "?").trim_end_matches('/').to_owned()),
                expected_output.map(ToOwned::to_owned),
            )
        }
    }

    #[test]
    fn legacy_positional_rule_format() {
        #[derive(Serialize)]
        struct Legacy<'a> {
            pattern: &'a str,
            template: &'a str,
        }

        let bytes = postcard::to_allocvec(&Legacy {
            pattern: "http://*",
            template: "https://$1",
        })
        .unwrap();
        let rule: UriMatchReplaceRule = postcard::from_bytes(&bytes).unwrap();
        assert!(rule.include_query_overwrite);
        assert_eq!(postcard::to_allocvec(&rule).unwrap(), bytes);
        postcard::to_allocvec(&rule.with_include_query_overwrite(false)).unwrap_err();
    }

    #[test]
    fn deserialize_serialize_uri_match_replace_rule() {
        for raw_json_input in [
            r##"{"pattern":"http://*","template":"https://$1"}"##,
            r##"{"pattern":"http://example.org/*","template":"http://example.com/$1"}"##,
            r##"{"pattern":"*/v1/*","template":"$1/v2/$2"}"##,
            r##"{"pattern":"*","template":"any.com"}"##,
        ] {
            let rule: UriMatchReplaceRule = serde_json::from_str(raw_json_input).unwrap();
            let raw_json_output = serde_json::to_string(&rule).unwrap();
            assert_eq!(raw_json_input, raw_json_output);
            let opposite = !rule.include_query_overwrite;
            let changed = rule.with_include_query_overwrite(opposite);
            let restored: UriMatchReplaceRule =
                serde_json::from_str(&serde_json::to_string(&changed).unwrap()).unwrap();
            assert_eq!(restored.include_query_overwrite, opposite);
        }
    }
}
