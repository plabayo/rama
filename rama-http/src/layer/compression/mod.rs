//! Middleware that compresses response bodies.
//!
//! If you require streaming compression (e.g. for SSE etc),
//! you most likely want to use the compression middleware from [`stream`] instead.
//!
//! # Example
//!
//! Example showing how to respond with the compressed contents of a file.
//!
//! ```rust
//! use rama_core::bytes::Bytes;
//! use rama_core::futures::stream::StreamExt;
//! use rama_core::error::BoxError;
//! use rama_http::body::Frame;
//! use rama_http::body::util::{BodyExt, StreamBody};
//! use rama_http::body::util::combinators::BoxBody as InnerBoxBody;
//! use rama_http::layer::compression::CompressionLayer;
//! use rama_http::{Body, Request, Response, header::ACCEPT_ENCODING};
//! use rama_core::service::service_fn;
//! use rama_core::{Service, Layer};
//! use std::convert::Infallible;
//! use tokio::fs::{self, File};
//! use rama_core::stream::io::ReaderStream;
//!
//! type BoxBody = InnerBoxBody<Bytes, std::io::Error>;
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), BoxError> {
//! async fn handle(req: Request) -> Result<Response<BoxBody>, Infallible> {
//!     // Open the file.
//!     let file = File::open("Cargo.toml").await.expect("file missing");
//!     // Convert the file into a `Stream` of `Bytes`.
//!     let stream = ReaderStream::new(file);
//!     // Convert the stream into a stream of data `Frame`s.
//!     let stream = stream.map(|res| match res {
//!         Ok(v) => Ok(Frame::data(v)),
//!         Err(e) => Err(e),
//!     });
//!     // Convert the `Stream` into a `Body`.
//!     let body = StreamBody::new(stream);
//!     // Erase the type because it's very hard to name in the function signature.
//!     let body = BodyExt::boxed(body);
//!     // Create response.
//!     Ok(Response::new(body))
//! }
//!
//! let mut service = (
//!     // Compress responses based on the `Accept-Encoding` header.
//!     CompressionLayer::new(),
//! ).into_layer(service_fn(handle));
//!
//! // Call the service.
//! let request = Request::builder()
//!     .header(ACCEPT_ENCODING, "gzip")
//!     .body(Body::default())?;
//!
//! let response = service
//!     .serve(request)
//!     .await?;
//!
//! assert_eq!(response.headers()["content-encoding"], "gzip");
//!
//! // Read the body
//! let bytes = response
//!     .into_body()
//!     .collect()
//!     .await?
//!     .to_bytes();
//!
//! // The compressed body should be smaller 🤞
//! let uncompressed_len = fs::read_to_string("Cargo.toml").await?.len();
//! assert!(bytes.len() < uncompressed_len);
//! #
//! # Ok(())
//! # }
//! ```
//!

use crate::headers::encoding::{AcceptEncoding, AcceptEncodingPreferences, Encoding};
use crate::headers::{ETag, HeaderDecode as _, HeaderMapExt as _, IfMatch};
use crate::layer::remove_header::remove_payload_metadata_headers;
use crate::{HeaderMap, HeaderValue, header};
use rama_utils::collections::smallvec::SmallVec;

pub mod predicate;
pub mod stream;

pub(crate) mod body;
mod layer;
mod pin_project_cfg;
mod service;

#[doc(inline)]
pub use self::{
    body::CompressionBody,
    layer::CompressionLayer,
    predicate::{DefaultPredicate, MirrorDecompressed, Predicate, PreferredEncoding},
    service::Compression,
};
#[doc(inline)]
pub use crate::layer::util::compression::CompressionLevel;

fn ensure_vary_accept_encoding(headers: &mut HeaderMap) {
    if headers.is_empty()
        || !headers.get_all(header::VARY).iter().any(|value| {
            value.as_bytes().split(|&b| b == b',').any(|token| {
                let token = token.trim_ascii();
                token == b"*" || token.eq_ignore_ascii_case(b"accept-encoding")
            })
        })
    {
        headers.append(header::VARY, header::ACCEPT_ENCODING.into());
    }
}

// RFC 9110 §8.8.3.3: a strong validator cannot identify two different codings.
// Keep opaque tag bytes intact, including obs-text.
fn weaken_etag(headers: &mut HeaderMap) {
    if let Some(tag) = headers.get_mut(header::ETAG)
        && tag.as_bytes().starts_with(b"\"")
    {
        let mut bytes = Vec::with_capacity(tag.as_bytes().len() + 2);
        bytes.extend_from_slice(b"W/");
        bytes.extend_from_slice(tag.as_bytes());
        if let Ok(mut weak) = HeaderValue::from_maybe_shared(bytes) {
            weak.set_sensitive(tag.is_sensitive());
            *tag = weak;
        }
    }
}

fn encoded_headers(headers: &mut HeaderMap, encoding: Encoding) {
    if !headers.is_empty() {
        remove_payload_metadata_headers(headers);
        headers.retain_names(|name| {
            !matches!(name.as_str(), "content-digest" | "repr-digest" | "digest")
        });
        weaken_etag(headers);
    }
    ensure_vary_accept_encoding(headers);
    headers.insert(header::CONTENT_ENCODING, HeaderValue::from(encoding));
}

// Keep the common single field inline. Only inspect the list on a 304.
#[inline]
fn if_none_match_values(headers: &HeaderMap) -> Option<SmallVec<[HeaderValue; 1]>> {
    let mut values = headers.get_all(header::IF_NONE_MATCH).iter();
    let first = values.next()?;
    let mut tags = SmallVec::new();
    tags.push(first.clone());
    for value in values {
        tags.push(value.clone());
    }
    Some(tags)
}

fn matches_strong(headers: &HeaderMap, values: &[HeaderValue]) -> bool {
    let Some(tag) = headers.get(header::ETAG) else {
        return false;
    };
    if !tag.as_bytes().starts_with(b"\"") {
        return false;
    }
    match values {
        [] => false,
        [value] if !value.as_bytes().contains(&b',') => {
            value.as_bytes().trim_ascii() == tag.as_bytes()
        }
        // If-None-Match shares If-Match's syntax. Use its strong comparison
        // for lists, including tags containing commas and repeated fields.
        _ => IfMatch::decode(&mut values.iter()).is_ok_and(|tags| {
            !tags.is_any()
                && headers
                    .typed_get::<ETag>()
                    .is_some_and(|tag| tags.precondition_passes(&tag))
        }),
    }
}

// A 304 often lacks the metadata needed to repeat the GET predicate.
// Without a matching strong validator, fall back to content negotiation.
fn revalidation_headers(
    headers: &mut HeaderMap,
    preferences: &AcceptEncodingPreferences<AcceptEncoding>,
    validators: &[HeaderValue],
) {
    if !headers.contains_key(header::CONTENT_ENCODING)
        && preferences
            .preferred()
            .is_some_and(|coding| coding != Encoding::Identity)
        && !matches_strong(headers, validators)
    {
        // A revalidating client often supplies exactly the weak form we
        // need. Reuse it only when the opaque bytes match the origin tag.
        if let [value] = validators
            && let Some(tag) = headers.get_mut(header::ETAG)
            && tag.as_bytes().starts_with(b"\"")
            && value.as_bytes().strip_prefix(b"W/") == Some(tag.as_bytes())
        {
            let sensitive = tag.is_sensitive() || value.is_sensitive();
            *tag = value.clone();
            tag.set_sensitive(sensitive);
        } else {
            weaken_etag(headers);
        }
        headers.retain_names(|name| {
            !matches!(
                name.as_str(),
                "content-length" | "content-digest" | "repr-digest" | "digest"
            )
        });
    }
    ensure_vary_accept_encoding(headers);
}

fn rejected_headers(headers: &mut HeaderMap) {
    headers.retain_names(|name| {
        !matches!(
            name.as_str(),
            "content-encoding"
                | "transfer-encoding"
                | "accept-ranges"
                | "content-length"
                | "content-type"
                | "content-range"
                | "content-location"
                | "content-language"
                | "content-disposition"
                | "etag"
                | "last-modified"
                | "age"
                | "expires"
                | "cache-control"
                | "trailer"
                | "content-digest"
                | "repr-digest"
                | "digest"
        )
    });
    ensure_vary_accept_encoding(headers);
}

/// Whether a client that sent `Accept-Encoding` refuses the coding `headers` already carry
/// (RFC 9110 §12.5.3). A coding the layer does not support is not judged.
fn refuses_present_coding(
    headers: &HeaderMap,
    preferences: &AcceptEncodingPreferences<AcceptEncoding>,
    supported: AcceptEncoding,
) -> bool {
    Encoding::maybe_from_content_encoding_header(headers, supported).is_some_and(|coding| {
        coding != Encoding::Identity && preferences.quality(coding).is_none_or(|q| q.as_u16() == 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::layer::compression::predicate::{MirrorDecompressed, PreferredEncoding, SizeAbove};
    use crate::layer::decompression::DecompressedFrom;

    use crate::header::{
        ACCEPT_ENCODING, ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
        CONTENT_TYPE, RANGE, VARY,
    };
    use crate::layer::util::compression::ZSTD_MAX_WINDOW_LOG;
    use crate::{
        HeaderMap, HeaderValue, Method, Request, Response, StreamingBody, body::util::BodyExt,
    };
    use async_compression::tokio::write::{BrotliDecoder, BrotliEncoder};
    use flate2::read::GzDecoder;
    use rama_core::Service;
    use rama_core::bytes::Bytes;
    use rama_core::error::BoxError;
    use rama_core::extensions::ExtensionsRef;
    use rama_core::service::service_fn;
    use rama_core::stream::io::StreamReader;
    use rama_http_types::Body;
    use rama_utils::octets::mib;
    use std::convert::Infallible;
    use std::io::Read;
    use std::sync::{Arc, RwLock};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn vary_matches_complete_tokens_across_field_lines() {
        for (value, count) in [
            ("*", 2),
            ("Accept-Encoding, Cookie", 2),
            ("X-Accept-Encoding", 3),
        ] {
            let mut headers = HeaderMap::new();
            headers.append(VARY, HeaderValue::from_static("Origin"));
            headers.append(VARY, HeaderValue::from_static(value));
            super::ensure_vary_accept_encoding(&mut headers);
            super::ensure_vary_accept_encoding(&mut headers);
            assert_eq!(headers.get_all(VARY).iter().count(), count, "{value}");
        }
    }

    #[test]
    fn weak_validator_preserves_opaque_bytes_and_sensitivity() {
        let mut headers = HeaderMap::new();
        let mut tag = HeaderValue::from_bytes(b"\"a,\xff\"").unwrap();
        tag.set_sensitive(true);
        headers.insert(crate::header::ETAG, tag);
        super::weaken_etag(&mut headers);
        super::weaken_etag(&mut headers);
        let tag = &headers[crate::header::ETAG];
        assert_eq!(tag.as_bytes(), b"W/\"a,\xff\"");
        assert!(tag.is_sensitive());
    }

    // Compression filter allows every other request to be compressed
    #[derive(Clone)]
    struct Always;

    impl Predicate for Always {
        fn should_compress<B>(&self, _: &mut rama_http_types::Response<B>) -> bool
        where
            B: StreamingBody,
        {
            true
        }
    }

    #[tokio::test]
    async fn declined_response_preserves_predicate_edits_without_accept_encoding() {
        #[derive(Clone)]
        struct Decline;
        impl predicate::Predicate for Decline {
            fn should_compress<B: StreamingBody>(&self, response: &mut Response<B>) -> bool {
                response
                    .headers_mut()
                    .insert(CONTENT_ENCODING, HeaderValue::from_static("br"));
                response.extensions().insert(PreferredEncoding::Brotli);
                false
            }
        }

        let svc = Compression::new(service_fn(handle)).with_compress_predicate(Decline);
        let res = svc.serve(Request::new(Body::empty())).await.unwrap();
        assert_eq!(res.headers()[CONTENT_ENCODING], "br");
        assert!(!res.headers().contains_key(VARY));
        assert_eq!(
            res.extensions().get_ref::<PreferredEncoding>(),
            Some(&PreferredEncoding::Brotli)
        );
        assert_eq!(
            res.into_body().collect().await.unwrap().to_bytes(),
            "Hello, World!"
        );
    }

    #[tokio::test]
    async fn gzip_works() {
        let svc = service_fn(handle);
        let svc = Compression::new(svc).with_compress_predicate(Always);

        // call the service
        let req = Request::builder()
            .header("accept-encoding", "gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        // read the compressed body
        let collected = res.into_body().collect().await.unwrap();
        let compressed_data = collected.to_bytes();

        // decompress the body
        // doing this with flate2 as that is much easier than async-compression and blocking during
        // tests is fine
        let mut decoder = GzDecoder::new(&compressed_data[..]);
        let mut decompressed = String::new();
        decoder.read_to_string(&mut decompressed).unwrap();

        assert_eq!(decompressed, "Hello, World!");
    }

    /// WBITS of a brotli stream header (RFC 7932 §9.1).
    fn brotli_window_bits(first: u8) -> u8 {
        if first & 1 == 0 {
            return 16;
        }
        match ((first >> 1) & 0b111, (first >> 4) & 0b111) {
            (0, 0) => 17,
            (0, short) => 8 + short,
            (long, _) => 17 + long,
        }
    }

    async fn compressed_response(
        make_body: impl Fn() -> Body + Send + Sync + 'static,
        streaming: bool,
        encoding: &'static str,
        quality: CompressionLevel,
    ) -> Bytes {
        let svc = service_fn(move |_: Request| {
            std::future::ready(Ok::<_, Infallible>(Response::new(make_body())))
        });
        let req = Request::builder()
            .header("accept-encoding", encoding)
            .body(Body::empty())
            .unwrap();
        if streaming {
            stream::StreamCompression::new(svc)
                .with_compress_predicate(Always)
                .with_quality(quality)
                .serve(req)
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
        } else {
            Compression::new(svc)
                .with_compress_predicate(Always)
                .with_quality(quality)
                .serve(req)
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
        }
    }

    async fn brotli_response(
        make_body: impl Fn() -> Body + Send + Sync + 'static,
        streaming: bool,
    ) -> (u8, Vec<u8>) {
        let compressed =
            compressed_response(make_body, streaming, "br", CompressionLevel::Default).await;
        let mut decoded = Vec::new();
        let mut decoder = BrotliDecoder::new(&mut decoded);
        decoder.write_all(&compressed).await.unwrap();
        decoder.shutdown().await.unwrap();
        (brotli_window_bits(compressed[0]), decoded)
    }

    #[tokio::test]
    async fn brotli_window_fits_a_body_of_known_length() {
        for streaming in [false, true] {
            for (len, bits) in [(1, 10), (1008, 10), (1009, 11), (65_536, 17), (1 << 22, 22)] {
                let data = Bytes::from(vec![b'x'; len]);
                let (window, decoded) = brotli_response(
                    {
                        let data = data.clone();
                        move || Body::from(data.clone())
                    },
                    streaming,
                )
                .await;
                assert_eq!(window, bits, "body of {len} bytes, streaming={streaming}");
                assert_eq!(decoded, data);
            }

            // The highest levels clamp to one level and keep the window within 8 MiB.
            let data: Bytes = (0..mib(1)).map(|i| (i * 7 % 251) as u8).collect();
            let mut outputs = Vec::new();
            for quality in [CompressionLevel::Best, CompressionLevel::Precise(u32::MAX)] {
                let compressed = compressed_response(
                    {
                        let data = data.clone();
                        move || Body::from(data.clone())
                    },
                    streaming,
                    "zstd",
                    quality,
                )
                .await;
                let mut decoder = zstd::stream::read::Decoder::new(&compressed[..]).unwrap();
                decoder.window_log_max(ZSTD_MAX_WINDOW_LOG).unwrap();
                let mut decoded = Vec::new();
                decoder.read_to_end(&mut decoded).unwrap();
                assert_eq!(decoded, data, "{quality:?}, streaming={streaming}");
                outputs.push(compressed);
            }
            assert_eq!(outputs[0], outputs[1], "streaming={streaming}");
        }
    }

    #[tokio::test]
    async fn brotli_window_stays_default_for_unknown_length() {
        for streaming in [false, true] {
            let (window, decoded) = brotli_response(
                || {
                    Body::from_stream(rama_core::futures::stream::iter([Ok::<_, BoxError>(
                        Bytes::from_static(b"Hello, World!"),
                    )]))
                },
                streaming,
            )
            .await;
            assert_eq!(window, 22);
            assert_eq!(decoded, b"Hello, World!");
        }
    }

    #[tokio::test]
    async fn x_gzip_works() {
        let svc = service_fn(handle);
        let svc = Compression::new(svc).with_compress_predicate(Always);

        // call the service
        let req = Request::builder()
            .header("accept-encoding", "x-gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        // we treat x-gzip as equivalent to gzip and don't have to return x-gzip
        // taking extra caution by checking all headers with this name
        assert_eq!(
            res.headers()
                .get_all("content-encoding")
                .iter()
                .collect::<Vec<&HeaderValue>>(),
            vec!(HeaderValue::from_static("gzip"))
        );

        // read the compressed body
        let collected = res.into_body().collect().await.unwrap();
        let compressed_data = collected.to_bytes();

        // decompress the body
        // doing this with flate2 as that is much easier than async-compression and blocking during
        // tests is fine
        let mut decoder = GzDecoder::new(&compressed_data[..]);
        let mut decompressed = String::new();
        decoder.read_to_string(&mut decompressed).unwrap();

        assert_eq!(decompressed, "Hello, World!");
    }

    #[tokio::test]
    async fn zstd_works() {
        let svc = service_fn(handle);
        let svc = Compression::new(svc).with_compress_predicate(Always);

        // call the service
        let req = Request::builder()
            .header("accept-encoding", "zstd")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        // read the compressed body
        let body = res.into_body();
        let compressed_data = body.collect().await.unwrap().to_bytes();

        // decompress the body
        let decompressed = zstd::stream::decode_all(std::io::Cursor::new(compressed_data)).unwrap();
        let decompressed = String::from_utf8(decompressed).unwrap();

        assert_eq!(decompressed, "Hello, World!");
    }

    #[tokio::test]
    async fn predicate_only_compresses_previously_decompressed_responses() {
        let svc = service_fn(async |_| {
            let res = Response::new(Body::from("Hello, World!"));
            res.extensions().insert(DecompressedFrom::Gzip);
            Ok::<_, Infallible>(res)
        });
        let svc = Compression::new(svc).with_compress_predicate(MirrorDecompressed::new());

        let req = Request::builder()
            .header("accept-encoding", "gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        assert_eq!(res.headers()[CONTENT_ENCODING], "gzip");

        let collected = res.into_body().collect().await.unwrap();
        let compressed_data = collected.to_bytes();

        let mut decoder = GzDecoder::new(&compressed_data[..]);
        let mut decompressed = String::new();
        decoder.read_to_string(&mut decompressed).unwrap();

        assert_eq!(decompressed, "Hello, World!");
    }

    #[tokio::test]
    async fn predicate_skips_responses_that_were_not_decompressed() {
        let svc =
            service_fn(async |_| Ok::<_, Infallible>(Response::new(Body::from("Hello, World!"))));
        let svc = Compression::new(svc).with_compress_predicate(MirrorDecompressed::new());

        let req = Request::builder()
            .header("accept-encoding", "gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        assert!(!res.headers().contains_key(CONTENT_ENCODING));

        let collected = res.into_body().collect().await.unwrap();
        assert_eq!(collected.to_bytes().as_ref(), b"Hello, World!");
    }

    #[tokio::test]
    async fn mirror_decompressed_sets_preferred_encoding() {
        let mut res = Response::new(Body::from("Hello, World!"));
        res.extensions().insert(DecompressedFrom::Brotli);

        let predicate = MirrorDecompressed::new();
        assert!(predicate.should_compress(&mut res));
        assert_eq!(
            res.extensions().get_ref::<PreferredEncoding>(),
            Some(&PreferredEncoding::Brotli)
        );
    }

    #[tokio::test]
    async fn respect_content_encoding_overrides_predicate_preference() {
        let svc = service_fn(async |_| {
            let mut res = Response::new(Body::from("Hello, World! Hello, World! Hello, World!"));
            res.headers_mut()
                .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            res.extensions().insert(PreferredEncoding::Brotli);
            Ok::<_, Infallible>(res)
        });
        let svc = Compression::new(svc)
            .with_respect_content_encoding_if_possible()
            .with_compress_predicate(Always);

        let req = Request::builder()
            .header("accept-encoding", "gzip, br")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        assert_eq!(res.headers()[CONTENT_ENCODING], "gzip");
    }

    #[tokio::test]
    async fn respect_content_encoding_negotiates_the_same_for_split_and_comma_lists() {
        for codings in [&["gzip", "br"][..], &["gzip, br"]] {
            let svc = service_fn(move |_| async move {
                let mut res = Response::new(Body::from("Hello, World!"));
                for coding in codings {
                    res.headers_mut()
                        .append(CONTENT_ENCODING, HeaderValue::from_static(coding));
                }
                Ok::<_, Infallible>(res)
            });
            let svc = Compression::new(svc)
                .with_respect_content_encoding_if_possible()
                .with_compress_predicate(Always);

            let req = Request::builder()
                .header(ACCEPT_ENCODING, "gzip;q=0.5, br")
                .body(Body::empty())
                .unwrap();
            let res = svc.serve(req).await.unwrap();
            assert_eq!(res.headers()[CONTENT_ENCODING], "br", "{codings:?}");
        }
    }

    #[tokio::test]
    async fn no_recompress() {
        const DATA: &str = "Hello, World! I'm already compressed with br!";

        let svc = service_fn(async |_| {
            let buf = {
                let mut buf = Vec::new();

                let mut enc = BrotliEncoder::new(&mut buf);
                enc.write_all(DATA.as_bytes()).await?;
                enc.flush().await?;
                buf
            };

            let resp = Response::builder()
                .header("content-encoding", "br")
                .body(Body::from(buf))
                .unwrap();
            Ok::<_, std::io::Error>(resp)
        });
        let svc = Compression::new(svc);

        // Prefer gzip but accept the existing Brotli representation.
        let req = Request::builder()
            .header("accept-encoding", "gzip, br;q=0.5")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert_eq!(res.status(), crate::StatusCode::OK);

        // check we didn't recompress
        assert_eq!(
            res.headers()
                .get("content-encoding")
                .and_then(|h| h.to_str().ok())
                .unwrap_or_default(),
            "br",
        );

        // read the compressed body
        let body = res.into_body();
        let data = body.collect().await.unwrap().to_bytes();

        // decompress the body
        let data = {
            let mut output_buf = Vec::new();
            let mut decoder = BrotliDecoder::new(&mut output_buf);
            decoder
                .write_all(&data)
                .await
                .expect("couldn't brotli-decode");
            decoder.flush().await.expect("couldn't flush");
            output_buf
        };

        assert_eq!(data, DATA.as_bytes());
    }

    async fn handle(_req: Request) -> Result<Response, Infallible> {
        let body = Body::from("Hello, World!");
        Ok(Response::builder().body(body).unwrap())
    }

    #[tokio::test]
    async fn will_not_compress_if_filtered_out() {
        use predicate::Predicate;

        const DATA: &str = "Hello world uncompressed";

        let svc_fn = service_fn(async |_| {
            let resp = Response::builder()
                // .header("content-encoding", "br")
                .body(Body::from(DATA.as_bytes()))
                .unwrap();
            Ok::<_, std::io::Error>(resp)
        });

        // Compression filter allows every other request to be compressed
        #[derive(Default, Clone)]
        struct EveryOtherResponse(Arc<RwLock<u64>>);

        impl Predicate for EveryOtherResponse {
            fn should_compress<B>(&self, _: &mut rama_http_types::Response<B>) -> bool
            where
                B: StreamingBody,
            {
                let mut guard = self.0.write().unwrap();
                let should_compress = !(*guard).is_multiple_of(2);
                *guard += 1;
                should_compress
            }
        }

        let svc = Compression::new(svc_fn).with_compress_predicate(EveryOtherResponse::default());
        let req = Request::builder()
            .header("accept-encoding", "br")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        // read the uncompressed body
        let body = res.into_body();
        let data = body.collect().await.unwrap().to_bytes();
        let still_uncompressed = String::from_utf8(data.to_vec()).unwrap();
        assert_eq!(DATA, &still_uncompressed);

        // Compression filter will compress the next body
        let req = Request::builder()
            .header("accept-encoding", "br")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert_eq!(res.headers()[CONTENT_ENCODING], "br");

        // read the compressed body
        let body = res.into_body();
        let data = body.collect().await.unwrap().to_bytes();
        assert_ne!(data, DATA.as_bytes());
    }

    #[tokio::test]
    async fn doesnt_compress_images() {
        async fn handle(_req: Request<Body>) -> Result<Response<Body>, Infallible> {
            let mut res = Response::new(Body::from(
                "a".repeat((SizeAbove::DEFAULT_MIN_SIZE * 2) as usize),
            ));
            res.headers_mut()
                .insert(CONTENT_TYPE, "image/png".parse().unwrap());
            Ok(res)
        }

        let svc = Compression::new(service_fn(handle));

        let res = svc
            .serve(
                Request::builder()
                    .header(ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(res.headers().get(CONTENT_ENCODING).is_none());
    }

    #[tokio::test]
    async fn does_compress_svg() {
        async fn handle(_req: Request<Body>) -> Result<Response<Body>, Infallible> {
            let mut res = Response::new(Body::from(
                "a".repeat((SizeAbove::DEFAULT_MIN_SIZE * 2) as usize),
            ));
            res.headers_mut()
                .insert(CONTENT_TYPE, "image/svg+xml".parse().unwrap());
            Ok(res)
        }

        let svc = Compression::new(service_fn(handle));

        let res = svc
            .serve(
                Request::builder()
                    .header(ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.headers()[CONTENT_ENCODING], "gzip");
    }

    #[tokio::test]
    async fn does_compress_grpc_web() {
        async fn handle(_req: Request<Body>) -> Result<Response<Body>, Infallible> {
            let mut res = Response::new(Body::from(
                "a".repeat((SizeAbove::DEFAULT_MIN_SIZE * 2) as usize),
            ));
            res.headers_mut()
                .insert(CONTENT_TYPE, "application/grpc-web+proto".parse().unwrap());
            Ok(res)
        }

        let svc = Compression::new(service_fn(handle));

        let res = svc
            .serve(
                Request::builder()
                    .header(ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.headers()[CONTENT_ENCODING], "gzip");
    }

    #[tokio::test]
    async fn compress_with_quality() {
        const DATA: &str = "Check compression quality level! Check compression quality level! Check compression quality level!";
        let level = CompressionLevel::Best;

        let svc = service_fn(async |_| {
            let resp = Response::builder()
                .body(Body::from(DATA.as_bytes()))
                .unwrap();
            Ok::<_, std::io::Error>(resp)
        });

        let svc = Compression::new(svc).with_quality(level);

        // call the service
        let req = Request::builder()
            .header("accept-encoding", "br")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        // read the compressed body
        let body = res.into_body();
        let compressed_data = body.collect().await.unwrap().to_bytes();

        // build the compressed body with the same quality level
        let compressed_with_level = {
            use async_compression::tokio::bufread::BrotliEncoder;

            let stream = Box::pin(rama_core::futures::stream::once(async {
                Ok::<_, std::io::Error>(DATA.as_bytes())
            }));
            let reader = StreamReader::new(stream);
            // the smallest window, as the body length is known and below 1 KiB
            let params = async_compression::brotli::EncoderParams::default()
                .quality(level.into_async_compression())
                .window_size(10);
            let mut enc = BrotliEncoder::with_params(reader, params);

            let mut buf = Vec::new();
            enc.read_to_end(&mut buf).await.unwrap();
            buf
        };

        assert_eq!(
            compressed_data,
            compressed_with_level.as_slice(),
            "Compression level is not respected"
        );
    }

    #[tokio::test]
    async fn should_not_compress_ranges() {
        let svc = service_fn(async |_| {
            let mut res = Response::new(Body::from("Hello"));
            let headers = res.headers_mut();
            headers.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
            headers.insert(CONTENT_RANGE, "bytes 0-4/*".parse().unwrap());
            Ok::<_, std::io::Error>(res)
        });
        let svc = Compression::new(svc).with_compress_predicate(Always);

        // call the service
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "gzip")
            .header(RANGE, "bytes=0-4")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        let headers = res.headers().clone();

        // read the uncompressed body
        let collected = res.into_body().collect().await.unwrap().to_bytes();

        assert_eq!(headers[ACCEPT_RANGES], "bytes");
        assert!(!headers.contains_key(CONTENT_ENCODING));
        assert_eq!(collected, "Hello");
    }

    #[tokio::test]
    async fn should_strip_accept_ranges_header_when_compressing() {
        let svc = service_fn(async |_| {
            let mut res = Response::new(Body::from("Hello, World!"));
            res.headers_mut()
                .insert(ACCEPT_RANGES, "bytes".parse().unwrap());
            Ok::<_, std::io::Error>(res)
        });
        let svc = Compression::new(svc).with_compress_predicate(Always);

        // call the service
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        let headers = res.headers().clone();

        // read the compressed body
        let collected = res.into_body().collect().await.unwrap();
        let compressed_data = collected.to_bytes();

        // decompress the body
        // doing this with flate2 as that is much easier than async-compression and blocking during
        // tests is fine
        let mut decoder = GzDecoder::new(&compressed_data[..]);
        let mut decompressed = String::new();
        decoder.read_to_string(&mut decompressed).unwrap();

        assert!(!headers.contains_key(ACCEPT_RANGES));
        assert_eq!(headers[CONTENT_ENCODING], "gzip");
        assert_eq!(decompressed, "Hello, World!");
    }

    #[tokio::test]
    async fn trailers_with_empty_body() {
        let svc = service_fn(|_req: Request<Body>| async {
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().unwrap());
            trailers.insert("grpc-message", "OK".parse().unwrap());
            let body = Body::empty().with_trailer_headers(trailers);
            Ok::<_, Infallible>(Response::builder().body(body).unwrap())
        });
        let svc = Compression::new(svc).with_compress_predicate(Always);

        let req = Request::builder()
            .header("accept-encoding", "gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        let collected = res.into_body().collect().await.unwrap();
        let trailers = collected.trailers().cloned().unwrap();
        assert_eq!(trailers["grpc-status"], "0");
        assert_eq!(trailers["grpc-message"], "OK");
    }

    #[tokio::test]
    async fn trailers_with_streamed_body() {
        // Simulate a gRPC-like streamed response: multiple data frames followed by trailers
        let svc = service_fn(|_req: Request<Body>| async {
            let stream = rama_core::stream::iter(vec![
                Ok::<_, BoxError>(Bytes::from("chunk1")),
                Ok(Bytes::from("chunk2")),
                Ok(Bytes::from("chunk3")),
            ]);
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().unwrap());
            let body = Body::from_stream(stream).with_trailer_headers(trailers);
            Ok::<_, Infallible>(Response::builder().body(body).unwrap())
        });
        let svc = Compression::new(svc).with_compress_predicate(Always);

        let req = Request::builder()
            .header("accept-encoding", "gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        let collected = res.into_body().collect().await.unwrap();
        let trailers = collected.trailers().cloned().unwrap();
        let compressed_data = collected.to_bytes();

        let mut decoder = GzDecoder::new(&compressed_data[..]);
        let mut decompressed = String::new();
        decoder.read_to_string(&mut decompressed).unwrap();

        assert_eq!(decompressed, "chunk1chunk2chunk3");
        assert_eq!(trailers["grpc-status"], "0");
    }

    #[tokio::test]
    async fn trailers_with_grpc_web_content_type() {
        let svc = service_fn(|_req: Request<Body>| async {
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().unwrap());
            let body = Body::from("a".repeat((SizeAbove::DEFAULT_MIN_SIZE * 2) as usize))
                .with_trailer_headers(trailers);
            let mut res = Response::new(body);
            res.headers_mut()
                .insert(CONTENT_TYPE, "application/grpc-web+proto".parse().unwrap());
            Ok::<_, Infallible>(res)
        });
        let svc = Compression::new(svc).with_compress_predicate(Always);

        let req = Request::builder()
            .header("accept-encoding", "gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        let collected = res.into_body().collect().await.unwrap();
        let trailers = collected.trailers().cloned().unwrap();
        assert_eq!(trailers["grpc-status"], "0");
    }

    #[tokio::test]
    async fn size_hint_identity() {
        const MSG: &str = "Hello, world!";
        let svc = service_fn(async |_| Ok::<_, std::io::Error>(Response::new(Body::from(MSG))));
        let svc = Compression::new(svc);

        let req = Request::new(Body::empty());
        let res = svc.serve(req).await.unwrap();
        let body = res.into_body();
        assert_eq!(body.size_hint().exact().unwrap(), MSG.len() as u64);
    }

    /// A representation of `x-size` bytes: as a body for GET, as a declared length for HEAD.
    async fn sized(req: Request) -> Result<Response, Infallible> {
        let size: usize = req.headers()["x-size"].to_str().unwrap().parse().unwrap();
        let body = if req.method() == rama_http_types::Method::HEAD {
            Body::empty()
        } else {
            Body::from("a".repeat(size))
        };
        Ok(Response::builder()
            .header(crate::header::ETAG, "\"v1\"")
            .header("content-digest", "test")
            .header("repr-digest", "test")
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, size)
            .body(body)
            .unwrap())
    }

    // RFC 9110 §9.3.2: a HEAD response carries the header fields its GET would, minus
    // those only known while generating the content, and never a body.
    #[tokio::test]
    async fn compressed_head_with_full_body_does_not_advertise_original_length() {
        let service = Compression::new(service_fn(async |_| {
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
        let svc = Compression::new(service_fn(sized));
        for size in [0usize, 10, 31, 32, 33, 4096] {
            for accept in [
                None,
                Some("gzip"),
                Some("br"),
                Some("identity"),
                Some("*;q=0"),
            ] {
                let request = |method: Method| {
                    let mut builder = Request::builder()
                        .method(method)
                        .header("x-size", size.to_string());
                    if let Some(accept) = accept {
                        builder = builder.header(ACCEPT_ENCODING, accept);
                    }
                    builder.body(Body::empty()).unwrap()
                };
                let get = svc.serve(request(Method::GET)).await.unwrap();
                let head = svc.serve(request(Method::HEAD)).await.unwrap();
                if get.headers().contains_key(CONTENT_ENCODING) {
                    assert_eq!(get.headers()[VARY], "accept-encoding");
                }
                let case = format!("size {size}, accept {accept:?}");
                assert_eq!(head.status(), get.status(), "{case}");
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
                for name in [crate::header::ETAG, CONTENT_ENCODING, VARY, CONTENT_TYPE] {
                    assert_eq!(
                        head.headers().get_all(&name).iter().collect::<Vec<_>>(),
                        get.headers().get_all(&name).iter().collect::<Vec<_>>(),
                        "{case}: {name}"
                    );
                }
                assert_eq!(
                    head.headers().get(CONTENT_LENGTH),
                    get.headers().get(CONTENT_LENGTH),
                    "{case}: a length is kept only where the GET keeps it"
                );
                let body = head.into_body().collect().await.unwrap().to_bytes();
                assert!(body.is_empty(), "{case}");
            }
        }
    }

    // RFC 9110 §9.3.6: CONNECT tunnels have no HTTP message body phase.
    #[tokio::test]
    async fn does_not_compress_connect_response() {
        let svc = Compression::new(service_fn(handle)).with_compress_predicate(Always);
        let req = Request::builder()
            .method(Method::CONNECT)
            .header(ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert!(
            !res.headers().contains_key(CONTENT_ENCODING),
            "CONNECT response must not carry Content-Encoding"
        );
    }

    // RFC 9110 §15.3.5: 204 No Content responses have no body.
    #[tokio::test]
    async fn does_not_compress_204_response() {
        let svc = Compression::new(service_fn(async |_| {
            Ok::<_, Infallible>(Response::builder().status(204).body(Body::empty()).unwrap())
        }))
        .with_compress_predicate(Always);
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert!(
            !res.headers().contains_key(CONTENT_ENCODING),
            "204 response must not carry Content-Encoding"
        );
    }

    // RFC 9110 §15.4.5: 304 Not Modified responses have no body.
    #[tokio::test]
    async fn does_not_compress_304_response() {
        let svc = Compression::new(service_fn(async |_| {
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
        }))
        .with_compress_predicate(Always);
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
            let res = svc.serve(req).await.unwrap();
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
        let svc = Compression::new(service_fn(async |_| {
            Ok::<_, Infallible>(Response::builder().status(100).body(Body::empty()).unwrap())
        }))
        .with_compress_predicate(Always);
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert!(
            !res.headers().contains_key(CONTENT_ENCODING),
            "1xx response must not carry Content-Encoding"
        );
    }

    // RFC 9110 §15.3.6: 205 Reset Content responses have no body.
    #[tokio::test]
    async fn does_not_compress_205_response() {
        let svc = Compression::new(service_fn(async |_| {
            Ok::<_, Infallible>(Response::builder().status(205).body(Body::empty()).unwrap())
        }))
        .with_compress_predicate(Always);
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert!(
            !res.headers().contains_key(CONTENT_ENCODING),
            "205 response must not carry Content-Encoding"
        );
    }

    #[tokio::test]
    async fn wildcard_q_zero_returns_406() {
        let svc = Compression::new(service_fn(handle)).with_compress_predicate(Always);
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "*;q=0")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        assert_eq!(res.status(), crate::StatusCode::NOT_ACCEPTABLE);
        assert!(
            res.headers()
                .get_all(crate::header::VARY)
                .iter()
                .any(|v| v.to_str().unwrap().contains("accept-encoding"))
        );
    }

    #[tokio::test]
    async fn wildcard_q_zero_with_gzip_picks_gzip() {
        let svc = Compression::new(service_fn(handle)).with_compress_predicate(Always);
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "*;q=0,gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        assert_eq!(res.status(), crate::StatusCode::OK);
        assert_eq!(res.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    }

    #[tokio::test]
    async fn wildcard_alone_compresses() {
        let svc = Compression::new(service_fn(handle)).with_compress_predicate(Always);
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "*")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        assert_eq!(res.status(), crate::StatusCode::OK);
        // `*` makes every encoding acceptable, so the best supported one is picked.
        assert!(res.headers().contains_key(CONTENT_ENCODING));
    }

    #[tokio::test]
    async fn identity_q_zero_alone_returns_406() {
        let svc = Compression::new(service_fn(handle)).with_compress_predicate(Always);
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "identity;q=0")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        assert_eq!(res.status(), crate::StatusCode::NOT_ACCEPTABLE);
    }

    // A body that already carries a coding is sent as is, so it is acceptable only when
    // the client accepts that coding.
    #[tokio::test]
    async fn refused_present_coding_returns_406() {
        let svc = Compression::new(service_fn(async |_| {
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
        }))
        .with_compress_predicate(Always);
        for (accept, status) in [
            (Some("gzip"), crate::StatusCode::NOT_ACCEPTABLE),
            (Some("gzip, br"), crate::StatusCode::OK),
            (None, crate::StatusCode::OK),
        ] {
            let mut req = Request::builder();
            if let Some(accept) = accept {
                req = req.header(ACCEPT_ENCODING, accept);
            }
            let res = svc.serve(req.body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(res.status(), status, "{accept:?}");
            if status == crate::StatusCode::OK {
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

    #[tokio::test]
    async fn identity_q_zero_with_gzip_picks_gzip() {
        let svc = Compression::new(service_fn(handle)).with_compress_predicate(Always);
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "identity;q=0,gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        assert_eq!(res.status(), crate::StatusCode::OK);
        assert_eq!(res.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    }

    #[tokio::test]
    async fn enforce_not_acceptable_opt_out_falls_back_to_identity() {
        // With 406 enforcement disabled, an otherwise-unsatisfiable Accept-Encoding falls back
        // to an uncompressed identity response instead of 406.
        let svc = Compression::new(service_fn(handle))
            .with_compress_predicate(Always)
            .with_enforce_not_acceptable(false);
        let req = Request::builder()
            .header(ACCEPT_ENCODING, "*;q=0")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        assert_eq!(res.status(), crate::StatusCode::OK);
        assert!(!res.headers().contains_key(CONTENT_ENCODING));
    }
}
