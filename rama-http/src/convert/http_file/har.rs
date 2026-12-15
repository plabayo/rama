use super::{Definition, Error, HttpFile, Payload};
use crate::{
    Request, header,
    layer::{
        har::spec,
        remove_header::{remove_hop_by_hop_request_headers, remove_proxy_auth_request_headers},
    },
};
use rama_core::{
    bytes::Bytes,
    error::{BoxError, BoxErrorExt as _, ErrorExt as _},
};
use std::borrow::Cow;

impl<'a> HttpFile<'a> {
    /// Borrow an archive's requests as one HTTP file, in capture order.
    /// Method, URL, header and body text refer to the archive. Only the
    /// definition and header lists are collected. Line numbers are one-based
    /// entry numbers. Captured text is literal, even when it resembles a
    /// variable, authentication helper or file reference.
    ///
    /// For binary bodies use [request_from_har] and [super::Encoder::write_external].
    /// For files on disk use [crate::layer::har::stream::read_requests].
    ///
    /// ```
    /// use rama_http::{convert::http_file::{Encoder, HttpFile}, layer::har::spec::Log};
    ///
    /// fn export(log: &Log) -> Result<Vec<u8>, rama_core::error::BoxError> {
    ///     let mut output = Encoder::new(Vec::new());
    ///     HttpFile::from_har(log)?.write_to(&mut output)?;
    ///     Ok(output.into_inner())
    /// }
    /// ```
    pub fn from_har(log: &'a spec::Log) -> Result<Self, BoxError> {
        let mut requests = Vec::with_capacity(log.entries.len());
        for (index, entry) in log.entries.iter().enumerate() {
            let har = &entry.request;
            let line = index + 1;

            let body = har
                .post_data
                .as_ref()
                .and_then(|p| p.text.as_deref())
                .unwrap_or_default();
            if !complete(har, body.len()) {
                return Err(BoxError::from_static_str(
                    "incomplete or binary HAR body requires separate handling",
                )
                .context_field("entry", line));
            }

            requests.push(Definition {
                line,
                literal: true,
                method: &har.method,
                target: Cow::Borrowed(&har.url),
                version: crate::Version::try_from(&har.http_version).ok(),
                headers: har
                    .headers
                    .iter()
                    .filter(|field| !field.name.starts_with(':'))
                    .map(|field| (field.name.as_str(), field.value.as_str()))
                    .collect(),
                body,
                title: None,
                comments: Default::default(),
                unsupported: None,
                diagnostic: None,
                response: None,
            });
        }
        Ok(Self {
            source: None,
            limits: Default::default(),
            variables: None,
            requests,
        })
    }
}

impl Definition<'_> {
    pub(super) fn resolve_literal(&self) -> Result<Request<Payload<'_>>, Error> {
        let mut builder = Request::builder()
            .method(self.method)
            .uri(self.target.as_ref());
        if let Some(version) = self.version {
            builder = builder.version(version);
        }
        let mut request = builder
            .body(Payload::Inline(Cow::Borrowed(self.body)))
            .map_err(|_err| self.error("invalid HAR request line"))?;
        for &(name, value) in self.headers() {
            let name = crate::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_err| self.error("invalid HAR header name"))?;
            let value = crate::HeaderValue::from_bytes(value.as_bytes())
                .map_err(|_err| self.error("invalid HAR header value"))?;
            request
                .headers_mut()
                .try_append(name, value)
                .map_err(|_err| self.error("too many HAR headers"))?;
        }
        prepare(&mut request).map_err(|reason| self.error(reason))?;
        Ok(request)
    }
}

fn complete(har: &spec::Request, len: usize) -> bool {
    (har.body_size < 0 || har.body_size as u64 == len as u64)
        && !har
            .post_data
            .as_ref()
            .is_some_and(|p| p.text.is_none() && p.params.as_ref().is_some_and(|v| !v.is_empty()))
}

/// Prepare an HTTP(S) request for replay or export from a borrowed HAR request.
/// Text payloads share storage. Binary payloads are decoded when size confirms
/// base64. Reject known incomplete bodies, userinfo and upgrades. Remove stale
/// transport headers and proxy credentials. Origin credentials are retained
/// for replay and filtered by the default [super::Encoder].
pub fn request_from_har(har: &spec::Request) -> Result<Request<Bytes>, BoxError> {
    let mut request = har.to_http_request()?;
    if !complete(har, request.body().len()) {
        return Err(BoxError::from_static_str(
            "missing or incomplete HAR request payload",
        ));
    }
    prepare(&mut request).map_err(BoxError::from_static_str)?;
    Ok(request)
}

fn prepare<B>(request: &mut Request<B>) -> Result<(), &'static str> {
    if !request.uri().scheme().is_some_and(|s| s.is_http())
        || request.uri().authority().is_none()
        || request.uri().userinfo().is_some()
        || request.headers().contains_key(header::UPGRADE)
    {
        return Err("expected an absolute HTTP(S) request without userinfo or upgrades");
    }

    let headers = request.headers_mut();
    remove_hop_by_hop_request_headers(headers);
    remove_proxy_auth_request_headers(headers);
    headers.remove(header::HOST);
    headers.remove(header::CONTENT_LENGTH);
    Ok(())
}
