use super::{HttpFile, Payload};
use crate::{HeaderName, HeaderValue, Version};
use rama_core::error::{BoxError, ErrorContext as _};
use rama_http_types::HttpRequestParts;
use std::io::{self, Write};

pub(super) fn framing(name: &HeaderName) -> bool {
    matches!(
        name.standard(),
        Some(
            crate::header::StandardHeader::ContentLength
                | crate::header::StandardHeader::TransferEncoding
        )
    )
}

/// Whether a literal payload can be written inline without activating file
/// syntax or losing significant boundary whitespace.
pub fn inline_safe(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    s.trim().len() == s.len()
        && memchr::memmem::find(bytes, b"{{").is_none()
        && !s.contains('\0')
        && !s.lines().any(|line| {
            let l = line.trim_start();
            super::parse::response_start(l)
                || l.starts_with('#')
                || l.starts_with("<\t")
                || l.starts_with("//")
                || l.starts_with("< ")
                || l.starts_with("<%")
                || l.starts_with("<@")
        })
}

/// Canonical request writer. Omits sensitive headers by default. Query
/// parameters and payloads may still contain secrets. Never writes sidecars
/// itself. Each record is validated before writing. An I/O error can
/// leave partial output.
#[derive(Debug)]
pub struct Encoder<W, F = fn(&HeaderName, &HeaderValue) -> bool> {
    writer: W,
    sensitive: bool,
    filter: F,
    scratch: Vec<u8>,
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

impl<W: Write> Encoder<W> {
    /// Wrap an output sink. Validation completes before each record is written.
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            sensitive: false,
            filter: |_, _| true,
            scratch: Vec::new(),
        }
    }
}

impl<W: Write, F: Fn(&HeaderName, &HeaderValue) -> bool> Encoder<W, F> {
    /// Further restrict the exported fields. A filtered field leaves no marker.
    pub fn with_header_filter<G: Fn(&HeaderName, &HeaderValue) -> bool>(
        self,
        filter: G,
    ) -> Encoder<W, G> {
        Encoder {
            writer: self.writer,
            sensitive: self.sensitive,
            scratch: self.scratch,
            filter,
        }
    }

    /// Opt in to writing sensitive headers. Proxy credentials remain excluded.
    #[must_use]
    pub fn with_sensitive_headers(mut self, enabled: bool) -> Self {
        self.sensitive = enabled;
        self
    }

    /// Access the output sink, for example to reuse a buffer across records.
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.writer
    }

    /// Return the underlying writer without flushing it.
    pub fn into_inner(self) -> W {
        self.writer
    }

    /// Encode a literal request. Use an external reference for ambiguous data.
    pub fn write_request(&mut self, parts: &impl HttpRequestParts, body: &[u8]) -> io::Result<()> {
        if !inline_safe(body) {
            return Err(invalid("payload requires an external file"));
        }
        self.head(parts)?;

        if !body.is_empty() {
            self.writer.write_all(b"\n")?;
            self.writer.write_all(body)?;
            self.writer.write_all(b"\n")?;
        }

        Ok(())
    }

    /// Write a reference to a caller-supplied payload.
    pub fn write_external(&mut self, parts: &impl HttpRequestParts, path: &str) -> io::Result<()> {
        if path.trim() != path
            || path.is_empty()
            || path.contains(['\r', '\n', '\0'])
            || path.contains("{{")
        {
            return Err(invalid("invalid external body reference"));
        }
        self.head(parts)?;
        writeln!(self.writer, "\n< {path}")
    }

    fn head(&mut self, parts: &impl HttpRequestParts) -> io::Result<()> {
        let uri = parts.uri().as_str();
        let method = parts.method().as_str();

        if super::parse::reserved(method)
            || uri.contains("{{")
            || uri.contains(['\r', '\n'])
            || parts.uri().userinfo().is_some()
            || method.starts_with(['#', '@'])
        {
            return Err(invalid("unrepresentable request line"));
        }
        let version = match parts.version() {
            Version::HTTP_10 => " HTTP/1.0",
            Version::HTTP_11 => " HTTP/1.1",
            Version::HTTP_2 => " HTTP/2",
            Version::HTTP_3 => " HTTP/3",
            _ => return Err(invalid("unsupported version")),
        };
        self.scratch.clear();
        self.scratch.reserve(64 + method.len() + uri.len());
        self.scratch.extend_from_slice(b"###\n");
        self.scratch.extend_from_slice(method.as_bytes());
        self.scratch.push(b' ');
        self.scratch.extend_from_slice(uri.as_bytes());
        self.scratch.extend_from_slice(version.as_bytes());
        self.scratch.push(b'\n');

        for (key, value) in parts.headers().ordered_iter() {
            if framing(key)
                || key == crate::header::PROXY_AUTHORIZATION
                || !(self.filter)(key, value)
            {
                continue;
            }
            if !self.sensitive
                && (key.is_sensitive()
                    || value.is_sensitive()
                    || crate::layer::remove_header::is_sensitive_header_name(key)
                    || key.as_str().eq_ignore_ascii_case("x-csrf-token"))
            {
                writeln!(self.scratch, "# omitted sensitive header {key}")?;
                continue;
            }
            let text =
                std::str::from_utf8(value.as_bytes()).map_err(|_err| invalid("non-UTF8 header"))?;
            if text.contains("{{")
                || text.contains(['\r', '\n'])
                || text.trim_ascii() != text
                || key.as_str().starts_with(['#', '&'])
            {
                return Err(invalid("unrepresentable header"));
            }
            key.write_original(&mut self.scratch);
            self.scratch.extend_from_slice(b": ");
            self.scratch.extend_from_slice(text.as_bytes());
            self.scratch.push(b'\n');
        }
        self.writer.write_all(&self.scratch)
    }
}

impl HttpFile<'_> {
    /// Resolve file defaults and write a canonical collection using the
    /// encoder's header policy. External references stay references.
    /// For custom variable lookup, resolve and encode each request separately.
    /// Earlier records may already be written when a later record fails.
    pub fn write_to<W: Write, F: Fn(&HeaderName, &HeaderValue) -> bool>(
        &self,
        encoder: &mut Encoder<W, F>,
    ) -> Result<(), BoxError> {
        for def in self.requests() {
            let request = self.resolve(def, |_| None)?;
            match request.body() {
                Payload::Inline(body) => encoder.write_request(&request, body.as_bytes()),
                Payload::External(path) => encoder.write_external(&request, path),
            }
            .context_field("line", def.line)?;
        }
        Ok(())
    }
}
