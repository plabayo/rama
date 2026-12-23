#![expect(
    clippy::allow_attributes,
    reason = "macro-generated `#[allow]` attributes whose underlying lints fire only for some expansions"
)]

use super::CompressionLevel;
use super::body::StreamCompressionBody;
use crate::StreamingBody;
use crate::headers::encoding::{AcceptEncoding, AcceptEncodingPreferences, Encoding};
use crate::layer::compression::predicate::{
    DefaultStreamPredicate, Predicate, PreferredEncoding, should_compress_as_get,
};
use crate::layer::compression::{
    encoded_headers, ensure_vary_accept_encoding, if_none_match_values, refuses_present_coding,
    rejected_headers, revalidation_headers,
};
use crate::{Request, Response, StatusCode, header};
use rama_core::Service;
use rama_core::extensions::ExtensionsRef;
use rama_core::telemetry::tracing;
use rama_http_headers::HeaderMapExt;
use rama_http_headers::TransferEncoding;
use rama_http_types::{Method, header::content_type::extract_essence};
use rama_utils::macros::define_inner_service_accessors;
use rama_utils::str::starts_with_ignore_ascii_case;

/// Compress response bodies of the underlying service.
///
/// This uses the `Accept-Encoding` header to pick an appropriate encoding and adds the
/// `Content-Encoding` header to responses.
///
/// See the [module docs](super::StreamCompression) for more details.
#[derive(Debug, Clone, ExtensionsRef)]
pub struct StreamCompression<S, P = DefaultStreamPredicate> {
    pub(crate) inner: S,
    pub(crate) accept: AcceptEncoding,
    pub(crate) predicate: P,
    pub(crate) quality: CompressionLevel,
    pub(crate) enforce_not_acceptable: bool,
}

impl<S> StreamCompression<S, DefaultStreamPredicate> {
    /// Creates a new `StreamCompression` wrapping the `service`.
    pub fn new(service: S) -> Self {
        Self {
            inner: service,
            accept: AcceptEncoding::default(),
            predicate: DefaultStreamPredicate::default(),
            quality: CompressionLevel::default(),
            enforce_not_acceptable: true,
        }
    }
}

impl<S, P> StreamCompression<S, P> {
    define_inner_service_accessors!();

    rama_utils::macros::generate_set_and_with! {
        /// Sets whether to enable the gzip encoding.
        pub fn gzip(mut self, enable: bool) -> Self {
            self.accept.set_gzip(enable);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Sets whether to enable the Deflate encoding.
        pub fn deflate(mut self, enable: bool) -> Self {
            self.accept.set_deflate(enable);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Sets whether to enable the Brotli encoding.
        pub fn br(mut self, enable: bool) -> Self {
            self.accept.set_br(enable);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Sets whether to enable the Zstd encoding.
        pub fn zstd(mut self, enable: bool) -> Self {
            self.accept.set_zstd(enable);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Sets the StreamCompression quality.
        ///
        /// Brotli uses quality 4 by default.
        pub fn quality(mut self, quality: CompressionLevel) -> Self {
            self.quality = quality;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Sets whether to respond with `406 Not Acceptable` when the client's
        /// `Accept-Encoding` header rejects every available representation
        /// (e.g. `*;q=0` or a lone `identity;q=0`), as recommended by RFC 9110 §12.5.3.
        ///
        /// Enabled by default. Disable to opt out and instead fall back to sending an
        /// uncompressed (identity) response regardless of the client's stated preference.
        pub fn enforce_not_acceptable(mut self, enable: bool) -> Self {
            self.enforce_not_acceptable = enable;
            self
        }
    }

    /// Replace the current StreamCompression predicate.
    ///
    /// Predicates are used to determine whether a response should be compressed or not.
    ///
    /// The default predicate is [`DefaultPredicate`]. See its documentation for more
    /// details on which responses it won't compress.
    ///
    /// [`DefaultPredicate`]: crate::layer::compression::DefaultPredicate
    #[must_use]
    pub fn with_compress_predicate<C>(self, predicate: C) -> StreamCompression<S, C>
    where
        C: Predicate,
    {
        StreamCompression {
            inner: self.inner,
            accept: self.accept,
            predicate,
            quality: self.quality,
            enforce_not_acceptable: self.enforce_not_acceptable,
        }
    }
}

impl<ReqBody, ResBody, S, P> Service<Request<ReqBody>> for StreamCompression<S, P>
where
    S: Service<Request<ReqBody>, Output = Response<ResBody>>,
    ResBody: StreamingBody<Data: Send + 'static, Error: Send + 'static> + Send + 'static,
    P: Predicate + Send + Sync + 'static,
    ReqBody: Send + 'static,
{
    type Output = Response<StreamCompressionBody<ResBody>>;
    type Error = S::Error;

    #[allow(unreachable_code, unused_mut, unused_variables, unreachable_patterns)]
    async fn serve(&self, req: Request<ReqBody>) -> Result<Self::Output, Self::Error> {
        let preferences = AcceptEncodingPreferences::from_headers(req.headers(), self.accept);
        let req_method = req.method().clone();
        let validators = if_none_match_values(req.headers());

        let mut res = self.inner.serve(req).await?;

        if res.status() == StatusCode::NOT_MODIFIED {
            revalidation_headers(
                res.headers_mut(),
                &preferences,
                validators.as_deref().unwrap_or_default(),
            );
            return Ok(res.map(StreamCompressionBody::empty));
        }
        // RFC 9110 §9.3.6 (CONNECT) and the body-prohibiting status codes (1xx Informational,
        // 204 No Content, 205 Reset Content) mean there is no representation
        // to encode (or to reject for the client). A HEAD response describes the GET one
        // (RFC 9110 §9.3.2), so it is decided alike and only its empty body is left as is.
        let is_head = req_method == Method::HEAD;
        let body_allowed = req_method != Method::CONNECT
            && !matches!(res.status().as_u16(), 100..=199 | 204 | 205);

        let should_compress = if body_allowed
            // never recompress responses that are already compressed
            && !res.headers().contains_key(header::CONTENT_ENCODING)
            // never compress responses that are ranges
            && !res.headers().contains_key(header::CONTENT_RANGE)
        {
            let (allows, decided) = should_compress_as_get(&self.predicate, res, is_head);
            res = decided;
            allows
        } else {
            false
        };

        let negotiated = negotiate_response_encoding(
            &preferences,
            res.extensions().get_ref::<PreferredEncoding>().copied(),
        )
        // A body sent as is keeps its coding, which the client may refuse as well.
        .filter(|&encoding| {
            let sent_as_is = !should_compress || encoding == Encoding::Identity;
            !(body_allowed
                && preferences.is_present()
                && sent_as_is
                && refuses_present_coding(res.headers(), &preferences, self.accept))
        });

        // RFC 9110 §12.5.3: when the client's `Accept-Encoding` rejects every available
        // representation (e.g. `*;q=0` or a lone `identity;q=0`), respond 406 Not Acceptable.
        // This can be opted out of, in which case we fall back to an identity response.
        let encoding = match negotiated {
            Some(encoding) => encoding,
            None if self.enforce_not_acceptable && body_allowed => {
                let (mut parts, body) = res.into_parts();
                parts.status = StatusCode::NOT_ACCEPTABLE;
                rejected_headers(&mut parts.headers);
                return Ok(Response::from_parts(
                    parts,
                    StreamCompressionBody::empty(body),
                ));
            }
            None => Encoding::Identity,
        };

        let (mut parts, body) = res.into_parts();

        if !should_compress || encoding == Encoding::Identity {
            if should_compress {
                ensure_vary_accept_encoding(&mut parts.headers);
            }
            return Ok(Response::from_parts(
                parts,
                StreamCompressionBody::identity(body),
            ));
        }
        if is_head {
            encoded_headers(&mut parts.headers, encoding);
            return Ok(Response::from_parts(
                parts,
                StreamCompressionBody::empty(body),
            ));
        }

        let always_flush = is_chunked_encoding(&parts.headers)
            || parts
                .headers
                .get("x-accel-buffering")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("no"))
            || is_streaming_content_type(&parts.headers);

        tracing::trace!(
            "should_compress = {should_compress}; always_flush = {always_flush}; encoding = {encoding}"
        );

        encoded_headers(&mut parts.headers, encoding);
        let body = match encoding {
            Encoding::Identity => {
                return Ok(Response::from_parts(
                    parts,
                    StreamCompressionBody::identity(body),
                ));
            }
            Encoding::Gzip => StreamCompressionBody::gzip(body, self.quality, always_flush),
            Encoding::Deflate => StreamCompressionBody::deflate(body, self.quality, always_flush),
            Encoding::Brotli => StreamCompressionBody::brotli(body, self.quality, always_flush),
            Encoding::Zstd => StreamCompressionBody::zstd(body, self.quality, always_flush),
        };

        let res = Response::from_parts(parts, body);
        Ok(res)
    }
}

/// Picks the response encoding, returning `None` when the client's `Accept-Encoding` rejects
/// every available representation (406 Not Acceptable per RFC 9110 §12.5.3).
fn negotiate_response_encoding(
    preferences: &AcceptEncodingPreferences<AcceptEncoding>,
    preferred: Option<PreferredEncoding>,
) -> Option<Encoding> {
    if let Some(preferred) = preferred.map(PreferredEncoding::as_encoding)
        && preferences.explicitly_accepts(preferred)
    {
        return Some(preferred);
    }

    preferences.preferred()
}

fn is_streaming_content_type(headers: &header::HeaderMap) -> bool {
    extract_essence(headers.get_all(header::CONTENT_TYPE)).is_some_and(|essence| {
        essence.eq_ignore_ascii_case("text/event-stream")
            || starts_with_ignore_ascii_case(&*essence, "application/grpc")
    })
}

fn is_chunked_encoding(headers: &header::HeaderMap) -> bool {
    !headers.contains_key(header::CONTENT_LENGTH)
        || headers
            .typed_get::<TransferEncoding>()
            .map(|te| te.is_chunked())
            .unwrap_or_default()
}
