use super::{Decompression, service::DefaultDecompressionMatcher};
use crate::headers::encoding::AcceptEncoding;
use rama_core::Layer;

/// Decompresses response bodies of the underlying service.
///
/// This adds the `Accept-Encoding` header to requests and transparently decompresses response
/// bodies based on the `Content-Encoding` header.
///
/// See the [module docs](crate::layer::decompression) for more details.
#[derive(Debug, Clone)]
pub struct DecompressionLayer<M = DefaultDecompressionMatcher> {
    accept: AcceptEncoding,
    insert_accept_encoding_header: bool,
    tolerate_decode_errors: bool,
    max_decoded_size: Option<usize>,
    matcher: M,
}

impl<M: Default> Default for DecompressionLayer<M> {
    fn default() -> Self {
        Self {
            accept: Default::default(),
            insert_accept_encoding_header: true,
            tolerate_decode_errors: false,
            max_decoded_size: None,
            matcher: Default::default(),
        }
    }
}

impl<S, M> Layer<S> for DecompressionLayer<M>
where
    M: Clone,
{
    type Service = Decompression<S, M>;

    fn layer(&self, service: S) -> Self::Service {
        Decompression {
            inner: service,
            accept: self.accept,
            insert_accept_encoding_header: self.insert_accept_encoding_header,
            tolerate_decode_errors: self.tolerate_decode_errors,
            max_decoded_size: self.max_decoded_size,
            matcher: self.matcher.clone(),
        }
    }
}

impl DecompressionLayer {
    /// Creates a new `DecompressionLayer`.
    #[must_use]
    pub fn new() -> Self {
        Default::default()
    }
}

impl<M> DecompressionLayer<M> {
    rama_utils::macros::generate_set_and_with! {
        /// Sets whether the layer inserts `Accept-Encoding` into requests when it is absent.
        ///
        /// By default it is `true`.
        pub fn insert_accept_encoding_header(mut self, insert: bool) -> Self {
            self.insert_accept_encoding_header = insert;
            self
        }
    }

    /// Replaces the request/response decompression matcher.
    ///
    /// The default matcher [`DefaultDecompressionMatcher`]
    /// matches any response which has a response payload to be decompressed.
    pub fn with_matcher<T>(self, matcher: T) -> DecompressionLayer<T> {
        DecompressionLayer {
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
        /// and upstream transport errors still propagate. Off by default.
        ///
        /// Intended for relays that decode → modify → re-encode a response (e.g. a
        /// MITM HTML rewriter): a truncated upstream body then yields a short-but-
        /// well-formed client stream rather than an aborted one.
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
