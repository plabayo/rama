use super::{Comments, Definition, Error, HttpFile, Limits};
use crate::Version;
use rama_utils::byte_set::is_http_token;
use std::borrow::Cow;

impl<'a> HttpFile<'a> {
    /// Parse a UTF-8 document with default limits.
    pub fn parse(source: &'a str) -> Result<Self, Error> {
        Self::parse_with_limits(source, Limits::default())
    }

    /// Parse without resolving templates. Blank lines around a body are layout.
    /// Use a sidecar to preserve significant leading or trailing blank lines.
    pub fn parse_with_limits(source: &'a str, limits: Limits) -> Result<Self, Error> {
        Self::read(source, limits, false)
    }

    /// Keep a malformed region in its original position for inspection or
    /// selection of an unrelated request. A region with a diagnostic cannot
    /// be resolved. Resource limits are always fatal.
    pub fn parse_recovering(source: &'a str, limits: Limits) -> Result<Self, Error> {
        Self::read(source, limits, true)
    }

    fn read(source: &'a str, limits: Limits, recover: bool) -> Result<Self, Error> {
        if source.len() > limits.bytes {
            return Err(Error {
                line: 1,
                column: 1,
                variable: None,
                message: "file too large",
            });
        }

        let mut file = Self {
            source: Some(source),
            limits,
            variables: None,
            requests: Vec::new(),
        };
        let input = source.strip_prefix('\u{feff}').unwrap_or(source);
        let mut region = Region::default();
        let mut offset = 0;

        let ends = memchr::memchr_iter(b'\n', input.as_bytes())
            .map(|pos| pos + 1)
            .chain((!input.is_empty() && !input.ends_with('\n')).then_some(input.len()));

        for (index, end) in ends.enumerate() {
            let start = offset;
            offset = end;
            let line = without_eol(&input[start..end]);

            if let Some(label) = line.strip_prefix("###") {
                region.finish(&mut file, input, start, recover)?;
                let label = label.trim_start_matches('#').trim();
                region = Region {
                    title: (!label.is_empty()).then_some(label),
                    ..Region::default()
                };
                continue;
            }

            if region.response.is_some() {
                continue;
            }
            if region.request.is_some() && response_start(line) {
                region.response = Some(start);
                continue;
            }
            if region.body.is_some()
                || region
                    .request
                    .as_ref()
                    .is_some_and(|r| r.unsupported.is_some())
            {
                continue;
            }

            let text = line.trim_ascii();
            let error = |message| Error {
                line: index + 1,
                column: line.len() - line.trim_ascii_start().len() + 1,
                variable: None,
                message,
            };

            if let Some(end) = region.block_end {
                if text.contains(end) {
                    region.block_end = None
                }
                continue;
            }
            if text.is_empty() {
                if region.request.is_some() {
                    region.body = Some(offset)
                }
                continue;
            }

            if let Some(c) = text.strip_prefix('#').or_else(|| text.strip_prefix("//")) {
                let dest = match &mut region.request {
                    Some(req) => &mut req.comments,
                    None => &mut region.comments,
                };
                if dest.len() >= limits.headers {
                    return Err(error("too many comments"));
                }
                dest.push(c.trim());
                continue;
            }

            let result = if let Some(req) = &mut region.request {
                if req.headers.len() >= limits.headers {
                    return Err(error("too many headers"));
                }
                header_line(req, line, text)
            } else if let Some(var) = text.strip_prefix('@') {
                if file.variables.as_ref().map_or(0, |vars| vars.len()) >= limits.variables {
                    return Err(error("too many variables"));
                }
                region.variable(&mut file, var)
            } else if text.starts_with('<') || text.starts_with("/*") {
                region.block_line = index + 1;
                if text.starts_with('<') {
                    region.unsupported = Some("unsupported preamble or script");
                }

                region.block_end = if text.starts_with("/*") {
                    Some("*/")
                } else if text.contains("{%") {
                    Some("%}")
                } else {
                    None
                };
                if region.block_end.is_some_and(|end| text.contains(end)) {
                    region.block_end = None
                }
                continue;
            } else {
                region.start(text, index + 1)
            };

            if let Err(message) = result {
                let diagnostic = error(message);
                if !recover {
                    return Err(diagnostic);
                }
                if let Some(req) = &mut region.request {
                    req.unsupported = Some(message);
                    req.diagnostic = Some(Box::new(diagnostic));
                } else {
                    if region.diagnostic.is_none() {
                        region.diagnostic = Some(Box::new(diagnostic));
                    }

                    // A broken assignment can precede a valid request. A
                    // broken request line must not turn a header into a URL.
                    if !text.starts_with('@') {
                        region.finish_diagnostic(recover, text)?;
                    }
                }
            }
        }

        region.finish(&mut file, input, input.len(), recover)?;

        Ok(file)
    }
}

/// Offsets into the original document avoid copying bodies and response handlers.
#[derive(Default)]
struct Region<'a> {
    title: Option<&'a str>,
    comments: Comments<'a>,
    request: Option<Definition<'a>>,
    unsupported: Option<&'static str>,
    diagnostic: Option<Box<Error>>,
    block_line: usize,
    block_end: Option<&'static str>,
    body: Option<usize>,
    response: Option<usize>,
}

impl<'a> Region<'a> {
    fn variable(&mut self, file: &mut HttpFile<'a>, var: &'a str) -> Result<(), &'static str> {
        let (name, value) = var.split_once('=').ok_or("expected variable assignment")?;
        let name = name.trim();

        if name.ends_with(':') {
            self.unsupported = Some("lazy variable assignment is unsupported");
            return Ok(());
        }

        if name.is_empty() || name.contains(['{', '}']) || name.contains(char::is_whitespace) {
            return Err("invalid variable name");
        }
        file.variables
            .get_or_insert_default()
            .insert(name, value.trim());

        Ok(())
    }

    fn start(&mut self, text: &'a str, line: usize) -> Result<(), &'static str> {
        let (head, version) = if text.contains('H')
            && let Some((left, suffix)) = text.rsplit_once(char::is_whitespace)
            && suffix.starts_with("HTTP/")
        {
            let version = match suffix {
                "HTTP/1.0" => Version::HTTP_10,
                "HTTP/1.1" => Version::HTTP_11,
                "HTTP/2" | "HTTP/2.0" => Version::HTTP_2,
                "HTTP/3" | "HTTP/3.0" => Version::HTTP_3,
                _ => return Err("unsupported HTTP version"),
            };
            (left.trim_end(), Some(version))
        } else {
            (text, None)
        };

        // Extension methods are tokens too. Constructing a Method here would
        // allocate for long extensions and repeat the work at resolution.
        let (method, target) = match head.split_once(char::is_whitespace) {
            Some((m, t)) if is_http_token(m.as_bytes()) => (m, t.trim_start()),
            _ => ("GET", head),
        };

        if target.is_empty() || target.starts_with(['<', '>']) {
            return Err("invalid request line");
        }

        self.request = Some(Definition {
            literal: false,
            line,
            title: self.title,
            comments: std::mem::take(&mut self.comments),
            method,
            target: Cow::Borrowed(target),
            version,
            headers: Default::default(),
            body: "",
            response: None,
            diagnostic: self.diagnostic.take(),
            unsupported: self
                .unsupported
                .or_else(|| reserved(method).then_some("unsupported protocol or file operation")),
        });

        Ok(())
    }

    #[cold]
    fn finish_diagnostic(&mut self, recover: bool, target: &'a str) -> Result<(), Error> {
        if self.block_end.is_some() {
            let error = Error {
                line: self.block_line,
                column: 1,
                variable: None,
                message: "unterminated script or comment",
            };
            if !recover {
                return Err(error);
            }
            self.diagnostic = Some(Box::new(error));
        }

        if let Some(diagnostic) = self.diagnostic.take() {
            self.request = Some(Definition {
                literal: false,
                line: diagnostic.line,
                title: self.title,
                comments: std::mem::take(&mut self.comments),
                method: "",
                target: Cow::Borrowed(target),
                version: None,
                headers: Default::default(),
                body: "",
                response: None,
                unsupported: Some(diagnostic.message),
                diagnostic: Some(diagnostic),
            });
        }

        Ok(())
    }

    fn finish(
        mut self,
        file: &mut HttpFile<'a>,
        input: &'a str,
        end: usize,
        recover: bool,
    ) -> Result<(), Error> {
        if self.block_end.is_some() || self.diagnostic.is_some() {
            self.finish_diagnostic(recover, "")?;
        }

        if let Some(mut req) = self.request {
            if file.requests.len() >= file.limits.requests {
                return Err(req.error("too many requests"));
            }
            req.response = self.response.map(|start| &input[start..end]);
            if let Some(pos) = self.body {
                req.body = trim_layout(&input[pos..self.response.unwrap_or(end)]);
            }
            // Most standalone documents contain just one request. Avoid
            // reserving space for four full definitions in that case.
            if file.requests.is_empty() && end == input.len() {
                file.requests.reserve_exact(1);
            }
            file.requests.push(req);
        }

        Ok(())
    }
}

fn header_line<'a>(
    req: &mut Definition<'a>,
    line: &str,
    text: &'a str,
) -> Result<(), &'static str> {
    let indented = matches!(line.as_bytes().first(), Some(b' ' | b'\t'));
    if req.headers.is_empty() && (indented || matches!(text.as_bytes().first(), Some(b'?' | b'&')))
    {
        req.target.to_mut().push_str(text);
        return Ok(());
    }

    if indented {
        req.unsupported = Some("folded headers are unsupported");
        return Ok(());
    }

    let (name, value) = text.split_once(':').ok_or("expected header")?;

    if !is_http_token(name.as_bytes()) {
        return Err("invalid header name");
    }
    req.headers.push((name, value.trim_ascii()));

    Ok(())
}

fn trim_layout(mut text: &str) -> &str {
    while text.as_bytes().first().is_some_and(u8::is_ascii_whitespace)
        && let Some((line, rest)) = text.split_once('\n')
        && line.trim_ascii().is_empty()
    {
        text = rest;
    }
    text = without_eol(text);

    while text.as_bytes().last().is_some_and(u8::is_ascii_whitespace)
        && let Some((rest, line)) = text.rsplit_once('\n')
        && line.trim_ascii().is_empty()
    {
        text = rest.strip_suffix('\r').unwrap_or(rest);
    }

    if text.trim_ascii().is_empty() {
        ""
    } else {
        text
    }
}

pub(super) fn reserved(method: &str) -> bool {
    if matches!(
        method,
        "GET" | "POST" | "HEAD" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
    ) {
        return false;
    }

    [
        "import",
        "run",
        "WEBSOCKET",
        "WS",
        "WSS",
        "GRPC",
        "SSE",
        "EVENTSOURCE",
        "MQTT",
        "AMQP",
        "GRAPHQL",
    ]
    .iter()
    .any(|k| method.eq_ignore_ascii_case(k))
}

#[inline]
pub(super) fn response_start(line: &str) -> bool {
    matches!(
        line.as_bytes(),
        [b'>', b' ' | b'\t' | b'>', ..] | [b'<', b'>', ..] | [b'>', b'{', b'%', ..]
    )
}

fn without_eol(s: &str) -> &str {
    s.strip_suffix("\r\n")
        .or_else(|| s.strip_suffix('\n'))
        .unwrap_or(s)
}
