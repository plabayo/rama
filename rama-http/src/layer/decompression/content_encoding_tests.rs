use std::{
    convert::Infallible,
    future::{Ready, ready},
    io::Write,
};

use flate2::{Compression, write::GzEncoder};
use rama_core::{Service, bytes::Bytes, extensions::ExtensionsRef as _, service::service_fn};
use rama_http_types::{
    Body, HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header,
};

use super::{DecompressedFrom, Decompression, DecompressionBody, RequestDecompression};
use crate::body::util::BodyExt as _;

const PLAIN: &[u8] = b"the original body";
const SINGLE_GZIP: &[&[&str]] = &[
    &["GzIp"],
    &["X-GzIp"],
    &[", \tGZIP, "],
    &["", "\tgzip", ","],
];
const UNSUPPORTED: &[&[&str]] = &[
    &["gzip", "gzip"],
    &["gzip, gzip"],
    &["gzip", "br"],
    &["gzip, br"],
    &["gzip", "unknown"],
    &["unknown", "gzip"],
    &["identity", "gzip"],
    &["gzip", "identity"],
    &["gzip; q=1"],
    &["", ","],
];

fn gzip(body: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

fn headers(codings: &[&str], body_len: usize) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for coding in codings {
        headers.append(
            header::CONTENT_ENCODING,
            HeaderValue::from_str(coding).unwrap(),
        );
    }
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body_len));
    headers
}

async fn echo_request(req: Request<DecompressionBody<Body>>) -> Result<Response, Infallible> {
    let (parts, body) = req.into_parts();
    let mut response = Response::new(Body::from(body.collect().await.unwrap().to_bytes()));
    *response.headers_mut() = parts.headers;
    Ok(response)
}

#[tokio::test]
async fn request_decompresses_single_coding_and_accepts_identity() {
    let svc = RequestDecompression::new(service_fn(echo_request));
    for codings in SINGLE_GZIP {
        let compressed = gzip(PLAIN);
        let mut req = Request::new(Body::from(compressed.clone()));
        *req.headers_mut() = headers(codings, compressed.len());
        let res = svc.serve(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{codings:?}");
        assert!(
            !res.headers().contains_key(header::CONTENT_ENCODING),
            "{codings:?}"
        );
        assert!(
            !res.headers().contains_key(header::CONTENT_LENGTH),
            "{codings:?}"
        );
        assert_eq!(
            res.into_body().collect().await.unwrap().to_bytes().as_ref(),
            PLAIN,
            "{codings:?}"
        );
    }

    let expected = headers(&["\tIDENTITY ,", ""], PLAIN.len());
    let mut req = Request::new(Body::from(PLAIN));
    *req.headers_mut() = expected.clone();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers(), &expected);
    assert_eq!(
        res.into_body().collect().await.unwrap().to_bytes().as_ref(),
        PLAIN
    );
}

#[tokio::test]
async fn request_rejects_or_passes_through_the_entire_unsupported_list() {
    let rejecting = RequestDecompression::new(service_fn(
        |_: Request<DecompressionBody<Body>>| -> Ready<Result<Response, Infallible>> {
            panic!("unsupported Content-Encoding reached the inner service");
        },
    ));
    let passthrough =
        RequestDecompression::new(service_fn(echo_request)).with_pass_through_unaccepted(true);
    let compressed = gzip(&gzip(PLAIN));
    for codings in UNSUPPORTED {
        let expected = headers(codings, compressed.len());
        let mut req = Request::new(Body::from(compressed.clone()));
        *req.headers_mut() = expected.clone();
        let res = rejecting.serve(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{codings:?}"
        );
        assert!(res.headers().contains_key(header::ACCEPT_ENCODING));

        let mut req = Request::new(Body::from(compressed.clone()));
        *req.headers_mut() = expected.clone();
        let res = passthrough.serve(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{codings:?}");
        assert_eq!(res.headers(), &expected, "{codings:?}");
        assert_eq!(
            res.into_body().collect().await.unwrap().to_bytes().as_ref(),
            compressed,
            "{codings:?}"
        );
    }
}

#[tokio::test]
async fn response_preserves_unsupported_lists_and_decodes_single_coding() {
    let gzip_once = gzip(PLAIN);
    let gzip_twice = gzip(&gzip_once);
    for (codings, decompress, wire) in SINGLE_GZIP
        .iter()
        .map(|codings| (*codings, true, gzip_once.as_slice()))
        .chain(
            UNSUPPORTED
                .iter()
                .map(|codings| (*codings, false, gzip_twice.as_slice())),
        )
        .chain([(&["IDENTITY"][..], false, PLAIN)])
    {
        for method in [Method::GET, Method::HEAD] {
            let mut expected = headers(codings, wire.len());
            expected.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            let response_headers = expected.clone();
            let response_body = if method == Method::HEAD {
                Bytes::new()
            } else {
                Bytes::copy_from_slice(wire)
            };
            let svc = Decompression::new(service_fn(move |_req: Request| {
                let mut response = Response::new(Body::from(response_body.clone()));
                *response.headers_mut() = response_headers.clone();
                ready(Ok::<_, Infallible>(response))
            }));
            let req = Request::builder()
                .method(method.clone())
                .body(Body::empty())
                .unwrap();
            let res = svc.serve(req).await.unwrap();
            let body = if decompress {
                assert_eq!(
                    res.extensions().get_ref::<DecompressedFrom>(),
                    Some(&DecompressedFrom::Gzip),
                    "{method} {codings:?}"
                );
                assert!(res.headers().is_empty(), "{method} {codings:?}");
                PLAIN
            } else {
                assert!(
                    res.extensions().get_ref::<DecompressedFrom>().is_none(),
                    "{method} {codings:?}"
                );
                assert_eq!(res.headers(), &expected, "{method} {codings:?}");
                wire
            };
            let body = if method == Method::HEAD { &[] } else { body };
            assert_eq!(
                res.into_body().collect().await.unwrap().to_bytes().as_ref(),
                body,
                "{method} {codings:?}"
            );
        }
    }
}
