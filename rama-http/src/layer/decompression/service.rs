use super::{DecompressedFrom, DecompressionBody, body::BodyInner};
use crate::headers::encoding::{AcceptEncoding, Encoding};
use crate::layer::remove_header::remove_payload_metadata_headers;
use crate::layer::util::compression::{CompressionLevel, WrapBody};
use crate::{
    Method, Request, Response, StreamingBody,
    header::{self, ACCEPT_ENCODING},
};
use rama_core::error::{BoxError, ErrorContext as _};
use rama_core::{
    Service,
    extensions::ExtensionsRef,
    matcher::service::{ServiceMatch, ServiceMatcher},
};
use rama_utils::macros::define_inner_service_accessors;
use std::convert::Infallible;

/// Decompresses response bodies of the underlying service.
///
/// This adds the `Accept-Encoding` header to requests and transparently decompresses response
/// bodies with one supported coding in the `Content-Encoding` header. Responses with
/// unsupported codings or multiple codings pass through unchanged.
///
/// See the [module docs](crate::layer::decompression) for more details.
#[derive(Debug, Clone, ExtensionsRef)]
pub struct Decompression<S, M = DefaultDecompressionMatcher> {
    pub(crate) inner: S,
    pub(crate) accept: AcceptEncoding,
    pub(crate) insert_accept_encoding_header: bool,
    pub(crate) tolerate_decode_errors: bool,
    pub(crate) max_decoded_size: Option<usize>,
    pub(crate) matcher: M,
}

impl<S> Decompression<S> {
    /// Creates a new `Decompression` wrapping the `service`.
    pub fn new(service: S) -> Self {
        Self {
            inner: service,
            accept: AcceptEncoding::default(),
            insert_accept_encoding_header: true,
            tolerate_decode_errors: false,
            max_decoded_size: None,
            matcher: DefaultDecompressionMatcher,
        }
    }
}

impl<S, M> Decompression<S, M> {
    define_inner_service_accessors!();

    rama_utils::macros::generate_set_and_with! {
        /// Sets whether the layer inserts `Accept-Encoding` into requests when it is absent.
        ///
        /// When disabled, the request header is forwarded as-is and the layer only advertises
        /// supported encodings if the request already contains an `Accept-Encoding` header.
        pub fn insert_accept_encoding_header(mut self, insert: bool) -> Self {
            self.insert_accept_encoding_header = insert;
            self
        }
    }

    /// Replaces the request/response decompression matcher.
    ///
    /// The matcher runs at request time and may select a second matcher to evaluate the response
    /// after the inner service returns. If no response matcher is selected or if the selected
    /// response matcher does not match, the response is left compressed even when Rama supports
    /// decompressing it.
    pub fn with_matcher<T>(self, matcher: T) -> Decompression<S, T> {
        Decompression {
            inner: self.inner,
            accept: self.accept,
            insert_accept_encoding_header: self.insert_accept_encoding_header,
            tolerate_decode_errors: self.tolerate_decode_errors,
            max_decoded_size: self.max_decoded_size,
            matcher,
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// End a response cleanly if decoding fails after output or while
        /// finishing at a clean body EOF. Invalid input before any output
        /// and upstream transport errors still propagate.
        ///
        /// For relays that decode → modify → re-encode a response (e.g. a MITM
        /// HTML rewriter): a truncated upstream body yields a short-but-well-formed
        /// client stream rather than an aborted one (RST_STREAM). Off by default;
        /// genuine upstream transport errors still propagate.
        pub fn tolerate_decode_errors(mut self, tolerate: bool) -> Self {
            self.tolerate_decode_errors = tolerate;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Fail a decoded response body with a length-limit error once it exceeds `limit` bytes.
        pub fn max_decoded_size(mut self, limit: Option<usize>) -> Self {
            self.max_decoded_size = limit;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Sets whether to request the gzip encoding.
        pub fn gzip(mut self, enable: bool) -> Self {
            self.accept.set_gzip(enable);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Sets whether to request the Deflate encoding.
        pub fn deflate(mut self, enable: bool) -> Self {
            self.accept.set_deflate(enable);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Sets whether to request the Brotli encoding.
        pub fn br(mut self, enable: bool) -> Self {
            self.accept.set_br(enable);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Sets whether to request the Zstd encoding.
        pub fn zstd(mut self, enable: bool) -> Self {
            self.accept.set_zstd(enable);
            self
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
/// Default request-time matcher for decompression.
///
/// It always enables a response-time decompression evaluation.
pub struct DefaultDecompressionMatcher;

#[derive(Debug, Clone, Copy, Default)]
/// Default response-time matcher for decompression.
///
/// It always allows response decompression when Rama supports the advertised encoding.
pub struct DefaultResponseDecompressionMatcher;

impl<ReqBody> ServiceMatcher<Request<ReqBody>> for DefaultDecompressionMatcher
where
    ReqBody: Send + 'static,
{
    type Service = DefaultResponseDecompressionMatcher;
    type Error = Infallible;
    type ModifiedInput = Request<ReqBody>;

    async fn match_service(
        &self,
        input: Request<ReqBody>,
    ) -> Result<ServiceMatch<Self::ModifiedInput, Self::Service>, Self::Error> {
        Ok(ServiceMatch {
            input,
            service: Some(DefaultResponseDecompressionMatcher),
        })
    }
}

impl<ResBody> ServiceMatcher<Response<ResBody>> for DefaultResponseDecompressionMatcher
where
    ResBody: Send + 'static,
{
    type Service = ();
    type Error = Infallible;
    type ModifiedInput = Response<ResBody>;

    async fn match_service(
        &self,
        input: Response<ResBody>,
    ) -> Result<ServiceMatch<Self::ModifiedInput, Self::Service>, Self::Error> {
        Ok(ServiceMatch {
            input,
            service: Some(()),
        })
    }
}

impl<S, M, ReqBody, ResBody> Service<Request<ReqBody>> for Decompression<S, M>
where
    S: Service<Request<ReqBody>, Output = Response<ResBody>, Error: Into<BoxError>>,
    M: ServiceMatcher<
            Request<ReqBody>,
            ModifiedInput = Request<ReqBody>,
            Service: ServiceMatcher<
                Response<ResBody>,
                ModifiedInput = Response<ResBody>,
                Service = (),
                Error: Into<BoxError>,
            >,
            Error: Into<BoxError>,
        >,
    ReqBody: Send + 'static,
    ResBody: StreamingBody<Data: Send + 'static, Error: Send + 'static> + Send + 'static,
{
    type Output = Response<DecompressionBody<ResBody>>;
    type Error = BoxError;

    async fn serve(&self, req: Request<ReqBody>) -> Result<Self::Output, Self::Error> {
        let ServiceMatch {
            input: mut req,
            service: maybe_response_matcher,
        } = self
            .matcher
            .match_service(req)
            .await
            .context("decompression matcher: request")?;

        if self.insert_accept_encoding_header
            && let header::Entry::Vacant(entry) = req.headers_mut().entry(ACCEPT_ENCODING)
            && let Some(accept) = self.accept.maybe_to_header_value()
        {
            entry.insert(accept);
        }

        let is_head = req.method() == Method::HEAD;
        let res = self.inner.serve(req).await.context("inner::serve")?;

        let ServiceMatch {
            input: res,
            service: should_decompress,
        } = if let Some(response_matcher) = maybe_response_matcher {
            response_matcher
                .into_match_service(res)
                .await
                .context("decompression matcher: response")?
        } else {
            ServiceMatch {
                input: res,
                service: None,
            }
        };

        let (mut parts, body) = res.into_parts();

        let encoding = should_decompress.and_then(|()| {
            Encoding::maybe_from_content_encoding_header(&parts.headers, self.accept)
        });
        let marker = match encoding {
            Some(Encoding::Gzip) => DecompressedFrom::Gzip,
            Some(Encoding::Deflate) => DecompressedFrom::Deflate,
            Some(Encoding::Brotli) => DecompressedFrom::Brotli,
            Some(Encoding::Zstd) => DecompressedFrom::Zstd,
            None | Some(Encoding::Identity) => {
                return Ok(Response::from_parts(
                    parts,
                    DecompressionBody::new(BodyInner::identity(body)),
                ));
            }
        };

        remove_payload_metadata_headers(&mut parts.headers);
        parts.extensions.insert(marker);

        // A bodyless response (such as to HEAD) describes the decoded representation
        // its GET would have, without an encoded stream to decode.
        if is_head || body.is_end_stream() {
            return Ok(Response::from_parts(
                parts,
                DecompressionBody::new(BodyInner::Empty { _inner: body }),
            ));
        }

        let body = match marker {
            DecompressedFrom::Gzip => BodyInner::gzip(
                WrapBody::new(body, CompressionLevel::default())
                    .with_tolerate_decode_errors(self.tolerate_decode_errors),
            ),
            DecompressedFrom::Deflate => BodyInner::deflate(
                WrapBody::new(body, CompressionLevel::default())
                    .with_tolerate_decode_errors(self.tolerate_decode_errors),
            ),
            DecompressedFrom::Brotli => BodyInner::brotli(
                WrapBody::new(body, CompressionLevel::default())
                    .with_tolerate_decode_errors(self.tolerate_decode_errors),
            ),
            DecompressedFrom::Zstd => BodyInner::zstd(
                WrapBody::new(body, CompressionLevel::default())
                    .with_tolerate_decode_errors(self.tolerate_decode_errors),
            ),
        };
        let body = DecompressionBody::new(body).with_decoded_limit(self.max_decoded_size);

        Ok(Response::from_parts(parts, body))
    }
}
