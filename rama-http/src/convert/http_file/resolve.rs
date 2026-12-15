use super::{Definition, Error, HttpFile};
use crate::headers::authorization::Credentials as _;
use crate::{HeaderName, HeaderValue, Request};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use rama_net::uri::Uri;
use rama_net::user::Basic;
use rand::RngExt as _;
use std::borrow::Cow;

const TARGET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'{')
    .add(b'}')
    .add(b'|')
    .add(b'\\')
    .add(b'^')
    .add(b'\x60');

const PATH: &AsciiSet = &TARGET.add(b'[').add(b']');

/// External payloads are references only. The caller owns authorization and I/O.
#[derive(Debug, PartialEq, Eq)]
pub enum Payload<'a> {
    Inline(Cow<'a, str>),
    /// Untrusted, possibly interpolated path with no implicit base directory.
    External(Cow<'a, str>),
}

/// Optional, explicitly enabled dynamic values. No ambient environment access.
pub fn dynamic_variable(key: &str) -> Option<String> {
    match key {
        "$uuid" | "$guid" | "$random.uuid" => Some(uuid::Uuid::new_v4().to_string()),
        "$timestamp" => Some(jiff::Timestamp::now().as_second().to_string()),
        "$datetime" | "$datetime iso8601" | "$isoTimestamp" => {
            Some(jiff::Timestamp::now().to_string())
        }
        "$randomInt" => Some(rand::rng().random_range(0..=1000).to_string()),
        _ => {
            let mut args = key.strip_prefix("$randomInt ")?.split_ascii_whitespace();
            let min = args.next()?.parse::<i64>().ok()?;
            let max = args.next()?.parse::<i64>().ok()?;
            (min < max && args.next().is_none())
                .then(|| rand::rng().random_range(min..max).to_string())
        }
    }
}

impl HttpFile<'_> {
    /// Resolve file defaults and caller overrides. Caller values are literal.
    /// Use a closure returning None for file variables alone. Transport framing
    /// is recalculated by the sender. Authorization accepts Basic credentials
    /// as a single encoded token, `user:password` or `user password`. Digest,
    /// AWS, Cognito and OpenID helpers are unsupported.
    pub fn resolve<'a>(
        &self,
        req: &'a Definition<'_>,
        lookup: impl FnMut(&str) -> Option<String>,
    ) -> Result<Request<Payload<'a>>, Error> {
        if let Some(diagnostic) = &req.diagnostic {
            return Err((**diagnostic).clone());
        }

        if req.response.is_some() {
            return Err(req.error("response directive requires explicit handling"));
        }

        if let Some(reason) = req.unsupported {
            return Err(req.error(reason));
        }

        if req.literal {
            return req.resolve_literal();
        }

        let mut ctx = Context {
            file: self,
            lookup,
            missing: None,
            remaining: self.limits.expanded_bytes,
            steps: self.limits.substitutions,
        };
        let mut expand = |s| {
            ctx.expand(s).map_err(|message| {
                let mut error = req.error(message);
                error.variable = ctx.missing.take();
                error
            })
        };

        let target = expand(req.target.as_ref())?;
        if target.chars().any(char::is_control) {
            return Err(req.error("control character in target"));
        }

        let encoded = encode_target(&target).map_err(|message| req.error(message))?;
        let uri = match encoded {
            Cow::Borrowed(value) => Uri::parse_strict(value),
            Cow::Owned(value) => Uri::parse_strict(value),
        }
        .map_err(|_err| req.error("invalid request target"))?;
        let mut builder = Request::builder().method(req.method).uri(uri);

        if let Some(version) = req.version {
            builder = builder.version(version)
        }

        let raw = req.body;
        let payload = if let Some(path) = raw
            .strip_prefix('<')
            .and_then(|s| s.strip_prefix([' ', '\t']))
        {
            if path.trim().is_empty() || path.contains(['\r', '\n']) {
                return Err(req.error("expected a single external body path"));
            }
            let path = expand(path.trim())?;
            if path.trim().is_empty() || path.contains(['\r', '\n', '\0']) {
                return Err(req.error("invalid external body path"));
            }
            Payload::External(path)
        } else {
            if memchr::memchr(b'<', raw.as_bytes()).is_some()
                && raw.lines().any(|line| {
                    let s = line.trim_start();
                    s.starts_with("< ")
                        || s.starts_with("<\t")
                        || s.starts_with("<>")
                        || s.starts_with("<%")
                        || s.starts_with("<@")
                })
            {
                return Err(req.error("unsupported body directive"));
            }
            Payload::Inline(expand(raw)?)
        };

        let mut request = builder
            .body(payload)
            .map_err(|_err| req.error("invalid request target or method"))?;

        for &(name, value) in &req.headers {
            let key = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_err| req.error("invalid header name"))?;
            let value = expand(value)?;
            let val = match value {
                Cow::Borrowed(s) => HeaderValue::from_bytes(s.as_bytes()),
                Cow::Owned(s) => HeaderValue::from_maybe_shared(s),
            }
            .map_err(|_err| req.error("invalid header value"))?;

            let val = if key == crate::header::AUTHORIZATION {
                authorization(val).ok_or_else(|| req.error("unsupported authorization helper"))?
            } else {
                val
            };
            if !super::encode::framing(&key) {
                request
                    .headers_mut()
                    .try_append(key, val)
                    .map_err(|_err| req.error("too many headers"))?;
            }
        }

        Ok(request)
    }
}

fn encode_target(target: &str) -> Result<Cow<'_, str>, &'static str> {
    let authority = target.split_once("://").filter(|(scheme, _)| {
        scheme
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    });

    if let Some((scheme, rest)) = authority {
        let end = memchr::memchr3(b'/', b'?', b'#', rest.as_bytes()).unwrap_or(rest.len());
        let host = &rest[..end];
        if host.contains(char::is_whitespace) {
            return Err("whitespace in authority");
        }

        // Preserve IPv6 delimiters, even with bracketed query keys.
        if host.contains('[') {
            let (prefix, path) = target.split_at(scheme.len() + 3 + end);
            if path.contains(['[', ']']) {
                return Ok(Cow::Owned(format!(
                    "{}{}",
                    utf8_percent_encode(prefix, TARGET),
                    utf8_percent_encode(path, PATH)
                )));
            }

            return Ok(utf8_percent_encode(target, TARGET).into());
        }
    }

    Ok(utf8_percent_encode(target, PATH).into())
}

// The delimiter is ASCII, so both resulting slices end on UTF-8 boundaries.
fn split_pair(text: &str, pair: [u8; 2]) -> Option<(&str, &str)> {
    let index = memchr::memmem::find(text.as_bytes(), &pair)?;
    Some((&text[..index], &text[index + 2..]))
}

// Only interpret helper syntax on input. A lone Basic token is already encoded.
fn authorization(mut value: HeaderValue) -> Option<HeaderValue> {
    let text = std::str::from_utf8(value.as_bytes()).ok()?;
    let (scheme, args) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
    let args = args.trim_start();

    if scheme.eq_ignore_ascii_case("Basic") {
        if let Some((user, password)) = args.split_once(char::is_whitespace) {
            if user.contains(':') {
                return None;
            }

            value = format!("{user}:{}", password.trim_start())
                .parse::<Basic>()
                .ok()?
                .encode()?;
        } else if args.contains(':') {
            value = args.parse::<Basic>().ok()?.encode()?;
        }
    } else if ["Digest", "AWS", "COGNITO", "openid"]
        .iter()
        .any(|name| name.eq_ignore_ascii_case(scheme))
    {
        return None;
    }
    value.set_sensitive(true);
    Some(value)
}

struct Context<'f, 's, F> {
    file: &'f HttpFile<'s>,
    lookup: F,
    missing: Option<Box<str>>,
    remaining: usize,
    steps: usize,
}

impl<F: FnMut(&str) -> Option<String>> Context<'_, '_, F> {
    fn expand<'a>(&mut self, s: &'a str) -> Result<Cow<'a, str>, &'static str> {
        if memchr::memmem::find(s.as_bytes(), b"{{").is_none() {
            return Ok(Cow::Borrowed(s));
        }

        let mut out = String::new();
        self.render(s, &mut out, 0)?;

        Ok(Cow::Owned(out))
    }

    fn push(&mut self, out: &mut String, s: &str) -> Result<(), &'static str> {
        self.remaining = self
            .remaining
            .checked_sub(s.len())
            .ok_or("expansion too large")?;
        out.push_str(s);

        Ok(())
    }

    fn render(&mut self, mut s: &str, out: &mut String, depth: usize) -> Result<(), &'static str> {
        if depth > 32 {
            return Err("cyclic or deeply nested variable");
        }

        while let Some((prefix, rest)) = split_pair(s, *b"{{") {
            self.steps = self.steps.checked_sub(1).ok_or("too many substitutions")?;
            self.push(out, prefix)?;
            let (key, tail) = split_pair(rest, *b"}}").ok_or("unterminated variable")?;
            let key = key.trim();
            if key.is_empty() {
                return Err("empty variable");
            }
            if let Some(value) = (self.lookup)(key) {
                self.push(out, &value)?
            } else if let Some(value) = self.file.variable(key) {
                self.render(value, out, depth + 1)?
            } else {
                // Never echo arbitrary template contents into diagnostics.
                if key.len() <= 128
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.$-".contains(&b))
                {
                    self.missing = Some(key.into());
                }
                return Err("unresolved variable");
            }
            s = tail;
        }
        self.push(out, s)
    }
}
