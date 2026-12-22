use super::StreamCompression;
use crate::headers::encoding::AcceptEncoding;
use crate::layer::compression::Predicate;
use crate::layer::compression::predicate::DefaultStreamPredicate;
use crate::layer::util::compression::CompressionLevel;
use rama_core::Layer;

/// Compress response bodies of the underlying service.
///
/// This uses the `Accept-Encoding` header to pick an appropriate encoding and adds the
/// `Content-Encoding` header to responses.
///
/// See the [module docs](crate::layer::compression) for more details.
#[derive(Clone, Debug)]
pub struct StreamCompressionLayer<P = DefaultStreamPredicate> {
    accept: AcceptEncoding,
    predicate: P,
    quality: CompressionLevel,
    enforce_not_acceptable: bool,
}

impl<P: Default> Default for StreamCompressionLayer<P> {
    fn default() -> Self {
        Self {
            accept: AcceptEncoding::default(),
            predicate: P::default(),
            quality: CompressionLevel::default(),
            enforce_not_acceptable: true,
        }
    }
}

impl<S, P> Layer<S> for StreamCompressionLayer<P>
where
    P: Predicate,
{
    type Service = StreamCompression<S, P>;

    fn layer(&self, inner: S) -> Self::Service {
        StreamCompression {
            inner,
            accept: self.accept,
            predicate: self.predicate.clone(),
            quality: self.quality,
            enforce_not_acceptable: self.enforce_not_acceptable,
        }
    }

    fn into_layer(self, inner: S) -> Self::Service {
        StreamCompression {
            inner,
            accept: self.accept,
            predicate: self.predicate,
            quality: self.quality,
            enforce_not_acceptable: self.enforce_not_acceptable,
        }
    }
}

impl StreamCompressionLayer {
    /// Creates a new [`StreamCompressionLayer`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the current compression predicate.
    pub fn with_compress_predicate<C>(self, predicate: C) -> StreamCompressionLayer<C>
    where
        C: Predicate,
    {
        StreamCompressionLayer {
            accept: self.accept,
            predicate,
            quality: self.quality,
            enforce_not_acceptable: self.enforce_not_acceptable,
        }
    }
}

impl<P> StreamCompressionLayer<P> {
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
        /// Sets the compression quality.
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
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::layer::compression::predicate::MirrorDecompressed;
    use crate::layer::decompression::DecompressedFrom;
    use crate::{
        Method, Request, Response, StatusCode,
        body::util::BodyExt,
        header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, VARY},
    };
    use rama_core::Service;
    use rama_core::extensions::ExtensionsRef;
    use rama_core::service::service_fn;
    use rama_core::stream::io::ReaderStream;
    use rama_http_types::{Body, StreamingBody as _};
    use std::convert::Infallible;
    use tokio::fs::File;

    async fn handle(_req: Request) -> Result<Response, Infallible> {
        // Open the file.
        let file = File::open("Cargo.toml").await.expect("file missing");
        // Convert the file into a `Stream`.
        let stream = ReaderStream::new(file);
        // Convert the `Stream` into a `Body`.
        let body = Body::from_stream(stream);
        // Create response.
        Ok(Response::new(body))
    }

    #[tokio::test]
    async fn accept_encoding_configuration_works() -> Result<(), rama_core::error::BoxError> {
        use std::io::Read;

        fn decode<R: Read>(mut r: R) -> std::io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            r.read_to_end(&mut buf)?;
            Ok(buf)
        }

        // Read the source file once so we can verify each response round-trips to the same bytes.
        let expected = tokio::fs::read("Cargo.toml").await?;

        // Configure a layer that only offers deflate, then confirm the response is actually
        // deflate-encoded by decoding it and comparing to the original content.
        let deflate_only_layer = StreamCompressionLayer::new()
            .with_quality(CompressionLevel::Best)
            .with_br(false)
            .with_gzip(false);

        let service = deflate_only_layer.into_layer(service_fn(handle));

        let request = Request::builder()
            .header(ACCEPT_ENCODING, "gzip, deflate, br")
            .body(Body::empty())?;

        let response = service.serve(request).await?;

        assert_eq!(response.headers()["content-encoding"], "deflate");

        let deflate_body = response.into_body().collect().await?.to_bytes();

        // The "deflate" Content-Encoding is RFC 1950 zlib framing (2-byte header + Adler-32),
        // not raw RFC 1951 deflate, so use ZlibDecoder rather than DeflateDecoder.
        let decoded = decode(flate2::bufread::ZlibDecoder::new(&deflate_body[..]))?;
        assert_eq!(decoded, expected);

        // Same check for brotli.
        let br_only_layer = StreamCompressionLayer::new()
            .with_quality(CompressionLevel::Best)
            .with_gzip(false)
            .with_deflate(false);

        let service = br_only_layer.into_layer(service_fn(handle));

        let request = Request::builder()
            .header(ACCEPT_ENCODING, "gzip, deflate, br")
            .body(Body::empty())?;

        let response = service.serve(request).await?;

        assert_eq!(response.headers()["content-encoding"], "br");

        let br_body = response.into_body().collect().await?.to_bytes();

        // 4096 is the decoder's internal read-buffer size, not a content-length bound.
        let decoded = decode(brotli::Decompressor::new(&br_body[..], 4096))?;
        assert_eq!(decoded, expected);

        Ok(())
    }

    #[tokio::test]
    async fn zstd_is_web_safe() -> Result<(), rama_core::error::BoxError> {
        // Test ensuring that zstd compression will not exceed an 8MiB window size; browsers do not
        // accept responses using 16MiB+ window sizes.

        async fn zeroes(_req: Request<Body>) -> Result<Response<Body>, Infallible> {
            Ok(Response::new(Body::from(vec![0u8; 18_874_368])))
        }
        // zstd will (I believe) lower its window size if a larger one isn't beneficial and
        // it knows the size of the input; use an 18MiB body to ensure it would want a
        // >=16MiB window (though it might not be able to see the input size here).

        let zstd_layer = StreamCompressionLayer::new()
            .with_quality(CompressionLevel::Best)
            .with_br(false)
            .with_deflate(false)
            .with_gzip(false);

        let service = zstd_layer.into_layer(service_fn(zeroes));

        let request = Request::builder()
            .header(ACCEPT_ENCODING, "zstd")
            .body(Body::empty())?;

        let response = service.serve(request).await?;

        assert_eq!(response.headers()["content-encoding"], "zstd");

        let body = response.into_body();
        let bytes = body.collect().await?.to_bytes();
        let mut dec = zstd::Decoder::new(&*bytes)?;
        dec.window_log_max(23)?; // Limit window size accepted by decoder to 2 ^ 23 bytes (8MiB)

        std::io::copy(&mut dec, &mut std::io::sink())?;

        Ok(())
    }

    #[tokio::test]
    async fn mirror_decompressed_prefers_original_encoding()
    -> Result<(), rama_core::error::BoxError> {
        let service = StreamCompressionLayer::new()
            .with_compress_predicate(MirrorDecompressed::new())
            .into_layer(service_fn(|_: Request<Body>| async {
                let res = Response::new(Body::from("Hello, World! Hello, World! Hello, World!"));
                res.extensions().insert(DecompressedFrom::Brotli);
                Ok::<_, Infallible>(res)
            }));

        let request = Request::builder()
            .header(ACCEPT_ENCODING, "gzip, br")
            .body(Body::empty())?;

        let response = service.serve(request).await?;

        assert_eq!(response.headers()["content-encoding"], "br");

        Ok(())
    }

    // RFC 9110 §9.3.2: a HEAD response carries the header fields its GET would, never a body.
    #[tokio::test]
    async fn compressed_head_with_full_body_does_not_advertise_original_length() {
        let service = StreamCompressionLayer::new().into_layer(service_fn(async |_| {
            Ok::<_, Infallible>(Response::new(Body::from("a".repeat(4096))))
        }));
        let request = Request::builder()
            .method("HEAD")
            .header(ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let response = service.serve(request).await.unwrap();
        assert_eq!(response.headers()["content-encoding"], "gzip");
        assert!(!response.headers().contains_key("content-length"));
        assert_eq!(response.body().size_hint().exact(), Some(0));
        assert!(response.body().is_end_stream());
    }

    #[tokio::test]
    async fn head_response_mirrors_get_headers() {
        async fn sized(req: Request) -> Result<Response, Infallible> {
            let body = if req.method() == Method::HEAD {
                Body::empty()
            } else {
                Body::from("a".repeat(4096))
            };
            Ok(Response::builder()
                .header(crate::header::ETAG, "\"v1\"")
                .header("content-digest", "test")
                .header("repr-digest", "test")
                .header(CONTENT_LENGTH, 4096)
                .body(body)
                .unwrap())
        }
        let service = StreamCompressionLayer::new().into_layer(service_fn(sized));
        for accept in ["gzip", "identity"] {
            let request = |method: Method| {
                Request::builder()
                    .method(method)
                    .header(ACCEPT_ENCODING, accept)
                    .body(Body::empty())
                    .unwrap()
            };
            let get = service.serve(request(Method::GET)).await.unwrap();
            let head = service.serve(request(Method::HEAD)).await.unwrap();
            if get.headers().contains_key(CONTENT_ENCODING) {
                assert_eq!(get.headers()[VARY], "accept-encoding");
            }
            if get.status() == crate::StatusCode::OK {
                let tag = if get.headers().contains_key(CONTENT_ENCODING) {
                    "W/\"v1\""
                } else {
                    "\"v1\""
                };
                for name in ["content-digest", "repr-digest"] {
                    for headers in [head.headers(), get.headers()] {
                        assert_eq!(
                            headers.contains_key(name),
                            !get.headers().contains_key(CONTENT_ENCODING)
                        );
                    }
                }
                assert_eq!(get.headers()[crate::header::ETAG], tag);
            }
            for name in [crate::header::ETAG, CONTENT_ENCODING, VARY, CONTENT_LENGTH] {
                assert_eq!(
                    head.headers().get(&name),
                    get.headers().get(&name),
                    "{accept}: {name}"
                );
            }
            let body = head.into_body().collect().await.unwrap().to_bytes();
            assert!(body.is_empty(), "{accept}");
        }
    }

    // RFC 9110 §9.3.6: CONNECT tunnels have no HTTP message body phase.
    #[tokio::test]
    async fn does_not_compress_connect_response() {
        let service = StreamCompressionLayer::new().into_layer(service_fn(handle));
        let req = Request::builder()
            .method(Method::CONNECT)
            .header(ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let res = service.serve(req).await.unwrap();
        assert!(
            !res.headers().contains_key(CONTENT_ENCODING),
            "CONNECT response must not carry Content-Encoding"
        );
    }

    // RFC 9110 §15.3.5: 204 No Content responses have no body.
    #[tokio::test]
    async fn does_not_compress_204_response() {
        let service =
            StreamCompressionLayer::new().into_layer(service_fn(async |_: Request<Body>| {
                Ok::<_, Infallible>(Response::builder().status(204).body(Body::empty()).unwrap())
            }));
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let res = service.serve(req).await.unwrap();
        assert!(
            !res.headers().contains_key(CONTENT_ENCODING),
            "204 response must not carry Content-Encoding"
        );
    }

    // RFC 9110 §15.4.5: 304 Not Modified responses have no body.
    #[tokio::test]
    async fn does_not_compress_304_response() {
        let service =
            StreamCompressionLayer::new().into_layer(service_fn(async |_: Request<Body>| {
                let mut tag = crate::HeaderValue::from_static("\"v1\"");
                tag.set_sensitive(true);
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(304)
                        .header(crate::header::ETAG, tag)
                        .header(VARY, "Origin, X-Accept-Encoding")
                        .header(CONTENT_LENGTH, 4096)
                        .body(Body::empty())
                        .unwrap(),
                )
            }));
        for (accept, validators, weak) in [
            (Some("gzip"), &[][..], true),
            (Some("gzip"), &["\"v1\""], false),
            (Some("gzip"), &["\"other\""], true),
            (Some("gzip"), &["*"], true),
            (Some("gzip"), &["W/\"v1\""], true),
            (Some("gzip"), &["\"old\", \"v1\""], false),
            (Some("gzip"), &["W/\"v1\"", "\"v1\""], false),
            (Some("identity"), &[], false),
            (None, &[], false),
        ] {
            let mut req = Request::builder();
            if let Some(value) = accept {
                req = req.header(ACCEPT_ENCODING, value);
            }
            for &value in validators {
                req = req.header(crate::header::IF_NONE_MATCH, value);
            }
            let req = req.body(Body::empty()).unwrap();
            let res = service.serve(req).await.unwrap();
            assert_eq!(
                res.headers()[crate::header::ETAG],
                if weak { "W/\"v1\"" } else { "\"v1\"" }
            );
            assert!(res.headers()[crate::header::ETAG].is_sensitive());
            assert_eq!(res.headers().contains_key(CONTENT_LENGTH), !weak);
            assert_eq!(
                res.headers().get_all(VARY).iter().collect::<Vec<_>>(),
                ["Origin, X-Accept-Encoding", "accept-encoding"]
            );
            assert!(
                !res.headers().contains_key(CONTENT_ENCODING),
                "304 response must not carry Content-Encoding"
            );
        }
    }

    // RFC 9110 §15.2: 1xx Informational responses have no body.
    #[tokio::test]
    async fn does_not_compress_1xx_response() {
        let service =
            StreamCompressionLayer::new().into_layer(service_fn(async |_: Request<Body>| {
                Ok::<_, Infallible>(Response::builder().status(100).body(Body::empty()).unwrap())
            }));
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let res = service.serve(req).await.unwrap();
        assert!(
            !res.headers().contains_key(CONTENT_ENCODING),
            "1xx response must not carry Content-Encoding"
        );
    }

    // RFC 9110 §15.3.6: 205 Reset Content responses have no body.
    #[tokio::test]
    async fn does_not_compress_205_response() {
        let service =
            StreamCompressionLayer::new().into_layer(service_fn(async |_: Request<Body>| {
                Ok::<_, Infallible>(Response::builder().status(205).body(Body::empty()).unwrap())
            }));
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let res = service.serve(req).await.unwrap();
        assert!(
            !res.headers().contains_key(CONTENT_ENCODING),
            "205 response must not carry Content-Encoding"
        );
    }

    // RFC 9110 §14.2: partial-content responses carry Content-Range; compressing
    // them would corrupt the byte-range offsets the client uses to reassemble the
    // resource, so the service must pass them through unchanged.
    #[tokio::test]
    async fn does_not_compress_range_response() {
        use crate::header::{CONTENT_ENCODING, CONTENT_RANGE};
        let service =
            StreamCompressionLayer::new().into_layer(service_fn(async |_: Request<Body>| {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(206)
                        .header(CONTENT_RANGE, "bytes 0-4/10")
                        .body(Body::from("hello"))
                        .unwrap(),
                )
            }));
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let res = service.serve(req).await.unwrap();
        assert!(
            !res.headers().contains_key(CONTENT_ENCODING),
            "range response must not carry Content-Encoding"
        );
    }

    // RFC 9110 §12.5.3: `*;q=0` rejects every representation, so the negotiation is
    // unsatisfiable and the middleware responds 406 Not Acceptable by default.
    #[tokio::test]
    async fn wildcard_q_zero_returns_406() {
        use crate::StatusCode;
        let service = StreamCompressionLayer::new().into_layer(service_fn(handle));
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "*;q=0")
            .body(Body::empty())
            .unwrap();
        let res = service.serve(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_ACCEPTABLE);
    }

    // A body that already carries a coding is sent as is, so it is acceptable only when
    // the client accepts that coding.
    #[tokio::test]
    async fn refused_present_coding_returns_406() {
        let service =
            StreamCompressionLayer::new().into_layer(service_fn(async |_: Request<Body>| {
                Ok::<_, Infallible>(
                    Response::builder()
                        .header(CONTENT_ENCODING, "br")
                        .header(CONTENT_LENGTH, 14)
                        .header(crate::header::ETAG, "\"v1\"")
                        .header("x-keep", "yes")
                        .header("content-type", "text/plain")
                        .header("cache-control", "public")
                        .body(Body::from("already brotli"))
                        .unwrap(),
                )
            }));
        for (accept, status) in [
            (Some("gzip"), StatusCode::NOT_ACCEPTABLE),
            (Some("gzip, br"), StatusCode::OK),
            (None, StatusCode::OK),
        ] {
            let mut req = Request::builder();
            if let Some(accept) = accept {
                req = req.header(ACCEPT_ENCODING, accept);
            }
            let res = service
                .serve(req.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), status, "{accept:?}");
            if status == StatusCode::OK {
                assert_eq!(res.headers()[CONTENT_ENCODING], "br");
                assert_eq!(
                    res.into_body().collect().await.unwrap().to_bytes(),
                    "already brotli"
                );
            } else {
                assert_eq!(res.headers()["x-keep"], "yes");
                assert_eq!(res.headers()[VARY], "accept-encoding");
                assert!(!res.headers().contains_key("content-type"));
                assert!(!res.headers().contains_key("cache-control"));
                for name in [CONTENT_ENCODING, CONTENT_LENGTH, crate::header::ETAG] {
                    assert!(!res.headers().contains_key(name));
                }
                assert!(
                    res.into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes()
                        .is_empty()
                );
            }
        }
    }

    // Disabling enforcement falls back to an uncompressed identity response instead of 406.
    #[tokio::test]
    async fn enforce_not_acceptable_opt_out_falls_back_to_identity() {
        use crate::StatusCode;
        let service = StreamCompressionLayer::new()
            .with_enforce_not_acceptable(false)
            .into_layer(service_fn(handle));
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "*;q=0")
            .body(Body::empty())
            .unwrap();
        let res = service.serve(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(!res.headers().contains_key(CONTENT_ENCODING));
    }
}
