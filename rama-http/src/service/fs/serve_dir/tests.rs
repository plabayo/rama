use crate::body::util::BodyExt;
use crate::header::ALLOW;
#[cfg(unix)]
use crate::service::fs::ServeDirSymlinkPolicy;
use crate::service::fs::serve_dir::DirSource;
use crate::service::fs::{
    DirectoryServeMode, ServeDir, ServeDirFileIo, ServeDirHiddenKinds, ServeFile,
};
use crate::{Body, HeaderValue, Request, StatusCode, StreamingBody};
use crate::{Method, Response, header};
use brotli::BrotliDecompress;
use flate2::bufread::{DeflateDecoder, GzDecoder};
use rama_core::Service;
use rama_core::bytes::Bytes;
use rama_core::extensions::{Extension, ExtensionsRef as _};
use rama_core::service::service_fn;
use rama_utils::fs::TempDir;
use rama_utils::include_dir::{Dir, DirEntry, File as EmbeddedFile, include_dir};
use std::convert::Infallible;
use std::fs::{File, FileTimes};
use std::io::Read;
#[cfg(windows)]
use std::io::Write as _;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[tokio::test]
async fn basic() {
    let svc = ServeDir::new("../rama-http");
    test_basic(svc).await;
}

#[tokio::test]
async fn basic_embedded() {
    let svc = ServeDir::new_embedded(include_dir!("$CARGO_MANIFEST_DIR"));
    test_basic(svc).await;
}

#[tokio::test]
async fn basic_on_worker() {
    let svc = ServeDir::new("../rama-http").with_file_io(ServeDirFileIo::Worker);
    test_basic(svc).await;
}

#[tokio::test]
async fn precompressed_br_on_worker() {
    let svc = ServeDir::new("../test-files")
        .with_precompressed_br()
        .with_file_io(ServeDirFileIo::Worker);
    test_precompressed_br(svc).await;
}

#[tokio::test]
async fn not_found_on_worker() {
    let svc = ServeDir::new("../test-files").with_file_io(ServeDirFileIo::Worker);
    test_not_found(svc).await;
}

async fn test_basic(svc: ServeDir) {
    let req = Request::builder()
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/markdown");

    let body = body_into_text(res.into_body()).await;

    let contents = std::fs::read_to_string("../rama-http/README.md").unwrap();
    assert_eq!(body, contents);
}

#[tokio::test]
async fn dot_dot_traversal_is_clamped_to_root() {
    let svc = ServeDir::new("../rama-http");

    // `..` segments are resolved and clamped at the path root (RFC 3986), so
    // each of these canonicalizes to `/README.md` and is served rather than
    // escaping the root or 404ing.
    for uri in [
        "/foo/../README.md",
        "/../../../README.md",
        "/a/b/../../README.md",
    ] {
        let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let res = svc.serve(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "uri: {uri}");
        assert_eq!(res.headers()["content-type"], "text/markdown", "uri: {uri}");
    }
}

#[tokio::test]
async fn basic_with_index() {
    let svc = ServeDir::new("../test-files");
    test_basic_with_index(svc).await;
}

#[tokio::test]
async fn basic_with_index_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_basic_with_index(svc).await;
}

async fn test_basic_with_index(svc: ServeDir) {
    let req = Request::new(Body::empty());
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CONTENT_TYPE], "text/html");

    let body = body_into_text(res.into_body()).await;

    #[cfg(target_os = "windows")]
    assert_eq!(body, "<b>HTML!</b>\r\n");
    #[cfg(not(target_os = "windows"))]
    assert_eq!(body, "<b>HTML!</b>\n");
}

#[tokio::test]
async fn head_request() {
    let svc = ServeDir::new("../test-files");
    test_head_request(svc).await;
}

#[tokio::test]
async fn head_request_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_head_request(svc).await;
}

async fn test_head_request(svc: ServeDir) {
    let req = Request::builder()
        .uri("/precompressed.txt")
        .method(Method::HEAD)
        .body(Body::empty())
        .unwrap();

    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.headers()["content-type"], "text/plain");
    #[cfg(target_os = "windows")]
    assert_eq!(res.headers()["content-length"], "11");
    #[cfg(not(target_os = "windows"))]
    assert_eq!(res.headers()["content-length"], "10");

    assert!(res.into_body().frame().await.is_none());
}

#[tokio::test]
async fn precompresed_head_request() {
    let svc = ServeDir::new("../test-files").with_precompressed_gzip();
    test_precompresed_head_request(svc).await;
}

#[tokio::test]
async fn precompresed_head_request_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES).with_precompressed_gzip();
    test_precompresed_head_request(svc).await;
}

async fn test_precompresed_head_request(svc: ServeDir) {
    let req = Request::builder()
        .uri("/precompressed.txt")
        .header("Accept-Encoding", "gzip")
        .method(Method::HEAD)
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.headers()["content-type"], "text/plain");
    assert_eq!(res.headers()["content-encoding"], "gzip");
    assert_eq!(res.headers()["content-length"], "30");

    assert!(res.into_body().frame().await.is_none());
}

#[tokio::test]
async fn with_custom_chunk_size() {
    let svc = ServeDir::new("../rama-http").with_buf_chunk_size(1024 * 32);
    test_with_custom_chunk_size(svc).await;
}

#[tokio::test]
async fn with_custom_chunk_size_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES).with_buf_chunk_size(1024 * 32);
    test_with_custom_chunk_size(svc).await;
}

async fn test_with_custom_chunk_size(svc: ServeDir) {
    let req = Request::builder()
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/markdown");

    let body = body_into_text(res.into_body()).await;

    let contents = std::fs::read_to_string("../rama-http/README.md").unwrap();
    assert_eq!(body, contents);
}

#[tokio::test]
async fn precompressed_gzip() {
    let svc = ServeDir::new("../test-files").with_precompressed_gzip();
    test_precompressed_gzip(svc).await;
}

#[tokio::test]
async fn precompressed_gzip_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES).with_precompressed_gzip();
    test_precompressed_gzip(svc).await;
}

async fn test_precompressed_gzip(svc: ServeDir) {
    let req = Request::builder()
        .uri("/precompressed.txt")
        .header("Accept-Encoding", "gzip")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.headers()["content-type"], "text/plain");
    assert_eq!(res.headers()["content-encoding"], "gzip");

    let body = res.into_body().collect().await.unwrap().to_bytes();
    let mut decoder = GzDecoder::new(&body[..]);
    let mut decompressed = String::new();
    decoder.read_to_string(&mut decompressed).unwrap();
    assert!(decompressed.starts_with("Test file"));
}

#[tokio::test]
async fn precompressed_br() {
    let svc = ServeDir::new("../test-files").with_precompressed_br();
    test_precompressed_br(svc).await;
}

#[tokio::test]
async fn precompressed_br_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES).with_precompressed_br();
    test_precompressed_br(svc).await;
}

async fn test_precompressed_br(svc: ServeDir) {
    let req = Request::builder()
        .uri("/precompressed.txt")
        .header("Accept-Encoding", "br")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.headers()["content-type"], "text/plain");
    assert_eq!(res.headers()["content-encoding"], "br");

    let body = res.into_body().collect().await.unwrap().to_bytes();
    let mut decompressed = Vec::new();
    BrotliDecompress(&mut &body[..], &mut decompressed).unwrap();
    let decompressed = String::from_utf8(decompressed.clone()).unwrap();
    assert!(decompressed.starts_with("Test file"));
}

#[tokio::test]
async fn precompressed_deflate() {
    let svc = ServeDir::new("../test-files").with_precompressed_deflate();
    test_precompressed_deflate(svc).await;
}

#[tokio::test]
async fn precompressed_deflate_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES).with_precompressed_deflate();
    test_precompressed_deflate(svc).await;
}

async fn test_precompressed_deflate(svc: ServeDir) {
    let request = Request::builder()
        .uri("/precompressed.txt")
        .header("Accept-Encoding", "deflate,br")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(request).await.unwrap();

    assert_eq!(res.headers()["content-type"], "text/plain");
    assert_eq!(res.headers()["content-encoding"], "deflate");

    let body = res.into_body().collect().await.unwrap().to_bytes();
    let mut decoder = DeflateDecoder::new(&body[..]);
    let mut decompressed = String::new();
    decoder.read_to_string(&mut decompressed).unwrap();
    assert!(decompressed.starts_with("Test file"));
}

#[tokio::test]
async fn unsupported_precompression_algorithm_fallbacks_to_uncompressed() {
    let svc = ServeDir::new("../test-files").with_precompressed_gzip();
    test_unsupported_precompression_algorithm_fallbacks_to_uncompressed(svc).await;
}

#[tokio::test]
async fn unsupported_precompression_algorithm_fallbacks_to_uncompressed_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES).with_precompressed_gzip();
    test_unsupported_precompression_algorithm_fallbacks_to_uncompressed(svc).await;
}

async fn test_unsupported_precompression_algorithm_fallbacks_to_uncompressed(svc: ServeDir) {
    let request = Request::builder()
        .uri("/precompressed.txt")
        .header("Accept-Encoding", "br")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(request).await.unwrap();

    assert_eq!(res.headers()["content-type"], "text/plain");
    assert!(res.headers().get("content-encoding").is_none());

    let body = res.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(body.starts_with("Test file"));
}

#[tokio::test]
async fn only_precompressed_variant_existing() {
    let svc = ServeDir::new("../test-files").with_precompressed_gzip();
    test_only_precompressed_variant_existing(svc).await;
}

#[tokio::test]
async fn only_precompressed_variant_existing_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES).with_precompressed_gzip();
    test_only_precompressed_variant_existing(svc).await;
}

async fn test_only_precompressed_variant_existing(svc: ServeDir) {
    let request = Request::builder()
        .uri("/only_gzipped.txt")
        .body(Body::empty())
        .unwrap();
    let res = svc.clone().serve(request).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // Should reply with gzipped file if client supports it
    let request = Request::builder()
        .uri("/only_gzipped.txt")
        .header("Accept-Encoding", "gzip")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(request).await.unwrap();

    assert_eq!(res.headers()["content-type"], "text/plain");
    assert_eq!(res.headers()["content-encoding"], "gzip");

    let body = res.into_body().collect().await.unwrap().to_bytes();
    let mut decoder = GzDecoder::new(&body[..]);
    let mut decompressed = String::new();
    decoder.read_to_string(&mut decompressed).unwrap();
    assert!(decompressed.starts_with("Test file"));
}

#[tokio::test]
async fn missing_precompressed_variant_fallbacks_to_uncompressed() {
    let svc = ServeDir::new("../test-files").with_precompressed_gzip();
    test_missing_precompressed_variant_fallbacks_to_uncompressed(svc).await;
}

#[tokio::test]
async fn missing_precompressed_variant_fallbacks_to_uncompressed_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES).with_precompressed_gzip();
    test_missing_precompressed_variant_fallbacks_to_uncompressed(svc).await;
}

async fn test_missing_precompressed_variant_fallbacks_to_uncompressed(svc: ServeDir) {
    let request = Request::builder()
        .uri("/missing_precompressed.txt")
        .header("Accept-Encoding", "gzip")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(request).await.unwrap();

    assert_eq!(res.headers()["content-type"], "text/plain");
    // Uncompressed file is served because compressed version is missing
    assert!(res.headers().get("content-encoding").is_none());

    let body = res.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(body.starts_with("Test file"));
}

#[tokio::test]
async fn missing_precompressed_variant_fallbacks_to_uncompressed_for_head_request() {
    let svc = ServeDir::new("../test-files").with_precompressed_gzip();
    test_missing_precompressed_variant_fallbacks_to_uncompressed_for_head_request(svc).await;
}

#[tokio::test]
async fn missing_precompressed_variant_fallbacks_to_uncompressed_for_head_request_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES).with_precompressed_gzip();
    test_missing_precompressed_variant_fallbacks_to_uncompressed_for_head_request(svc).await;
}

async fn test_missing_precompressed_variant_fallbacks_to_uncompressed_for_head_request(
    svc: ServeDir,
) {
    let request = Request::builder()
        .uri("/missing_precompressed.txt")
        .header("Accept-Encoding", "gzip")
        .method(Method::HEAD)
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(request).await.unwrap();

    assert_eq!(res.headers()["content-type"], "text/plain");
    #[cfg(target_os = "windows")]
    assert_eq!(res.headers()["content-length"], "11");
    #[cfg(not(target_os = "windows"))]
    assert_eq!(res.headers()["content-length"], "10");
    // Uncompressed file is served because compressed version is missing
    assert!(res.headers().get("content-encoding").is_none());

    assert!(res.into_body().frame().await.is_none());
}

#[tokio::test]
async fn access_to_sub_dirs() {
    let svc = ServeDir::new("../rama-http");
    test_access_to_sub_dirs(svc).await;
}

#[tokio::test]
async fn access_to_sub_dirs_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_access_to_sub_dirs(svc).await;
}

async fn test_access_to_sub_dirs(svc: ServeDir) {
    let req = Request::builder()
        .uri("/Cargo.toml")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/x-toml");

    let body = body_into_text(res.into_body()).await;

    let contents = std::fs::read_to_string("../rama-http/Cargo.toml").unwrap();
    assert_eq!(body, contents);
}

#[tokio::test]
async fn not_found() {
    let svc = ServeDir::new("..");
    test_not_found(svc).await;
}

#[tokio::test]
async fn not_found_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_not_found(svc).await;
}

async fn test_not_found(svc: ServeDir) {
    let req = Request::builder()
        .uri("/not-found")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(res.headers().get(header::CONTENT_TYPE).is_none());

    let body = body_into_text(res.into_body()).await;
    assert!(body.is_empty());
}

#[tokio::test]
async fn try_call_returns_not_found_error() {
    let svc = ServeDir::new("..");
    let req = Request::builder()
        .uri("/not-found")
        .body(Body::empty())
        .unwrap();

    let err = svc
        .try_call(req)
        .await
        .expect_err("a missing file should remain an I/O error for try_call");

    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

#[tokio::test]
async fn try_call_embedded_missing_asset_is_not_an_io_error() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    let req = Request::builder()
        .uri("/not-found")
        .body(Body::empty())
        .unwrap();

    let res = svc.try_call(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn try_call_uses_fallback_for_not_found_error() {
    async fn fallback(_: Request) -> Result<Response, Infallible> {
        Ok(Response::new(Body::from("fallback")))
    }

    let svc = ServeDir::new("..").fallback(service_fn(fallback));
    let req = Request::builder()
        .uri("/not-found")
        .body(Body::empty())
        .unwrap();
    let res = svc.try_call(req).await.unwrap();

    assert_eq!(body_into_text(res.into_body()).await, "fallback");
}

#[cfg(target_family = "unix")]
#[tokio::test]
async fn try_call_returns_not_a_directory_error() {
    let svc = ServeDir::new("../test-files");
    let req = Request::builder()
        .uri("/index.html/some_file")
        .body(Body::empty())
        .unwrap();

    let err = svc
        .try_call(req)
        .await
        .expect_err("a non-directory path component should remain an I/O error");

    assert_eq!(err.kind(), std::io::ErrorKind::NotADirectory);
}

#[tokio::test]
async fn not_found_when_not_a_directory() {
    let svc = ServeDir::new("../test-files");

    // `index.html` is a file, and we are trying to request
    // it as a directory.
    let req = Request::builder()
        .uri("/index.html/some_file")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    // This should lead to a 404
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(res.headers().get(header::CONTENT_TYPE).is_none());

    let body = body_into_text(res.into_body()).await;
    assert!(body.is_empty());
}

#[tokio::test]
async fn not_found_precompressed() {
    let svc = ServeDir::new("../test-files").with_precompressed_gzip();
    test_not_found_precompressed(svc).await;
}

#[tokio::test]
async fn not_found_precompressed_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES).with_precompressed_gzip();
    test_not_found_precompressed(svc).await;
}

async fn test_not_found_precompressed(svc: ServeDir) {
    let req = Request::builder()
        .uri("/not-found")
        .header("Accept-Encoding", "gzip")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(res.headers().get(header::CONTENT_TYPE).is_none());

    let body = body_into_text(res.into_body()).await;
    assert!(body.is_empty());
}

#[tokio::test]
async fn fallbacks_to_different_precompressed_variant_if_not_found_for_head_request() {
    let svc = ServeDir::new("../test-files")
        .with_precompressed_gzip()
        .with_precompressed_br();
    test_fallbacks_to_different_precompressed_variant_if_not_found_for_head_request(svc).await;
}

#[tokio::test]
async fn fallbacks_to_different_precompressed_variant_if_not_found_for_head_request_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES)
        .with_precompressed_gzip()
        .with_precompressed_br();
    test_fallbacks_to_different_precompressed_variant_if_not_found_for_head_request(svc).await;
}

async fn test_fallbacks_to_different_precompressed_variant_if_not_found_for_head_request(
    svc: ServeDir,
) {
    let req = Request::builder()
        .uri("/precompressed_br.txt")
        .header("Accept-Encoding", "gzip,br,deflate")
        .method(Method::HEAD)
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.headers()["content-type"], "text/plain");
    assert_eq!(res.headers()["content-encoding"], "br");
    assert_eq!(res.headers()["content-length"], "15");

    assert!(res.into_body().frame().await.is_none());
}

#[tokio::test]
async fn fallbacks_to_different_precompressed_variant_if_not_found() {
    let svc = ServeDir::new("../test-files")
        .with_precompressed_gzip()
        .with_precompressed_br();
    test_fallbacks_to_different_precompressed_variant_if_not_found(svc).await;
}

#[tokio::test]
async fn fallbacks_to_different_precompressed_variant_if_not_found_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES)
        .with_precompressed_gzip()
        .with_precompressed_br();
    test_fallbacks_to_different_precompressed_variant_if_not_found(svc).await;
}

async fn test_fallbacks_to_different_precompressed_variant_if_not_found(svc: ServeDir) {
    let req = Request::builder()
        .uri("/precompressed_br.txt")
        .header("Accept-Encoding", "gzip,br,deflate")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.headers()["content-type"], "text/plain");
    assert_eq!(res.headers()["content-encoding"], "br");

    let body = res.into_body().collect().await.unwrap().to_bytes();
    let mut decompressed = Vec::new();
    BrotliDecompress(&mut &body[..], &mut decompressed).unwrap();
    let decompressed = String::from_utf8(decompressed.clone()).unwrap();
    assert!(decompressed.starts_with("Test file"));
}

#[tokio::test]
async fn redirect_to_trailing_slash_on_dir() {
    const FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    for svc in [
        ServeDir::new("../test-files"),
        ServeDir::new_embedded(FILES),
    ] {
        for (target, expected) in [
            ("/foo", "/foo/"),
            ("//foo", "/foo/"),
            ("/foo?", "/foo/?"),
            ("//foo?a=1&a=%26#fragment", "/foo/?a=1&a=%26"),
            ("///f%6Fo?q=a%2Fb", "/f%6Fo/?q=a%2Fb"),
            ("https://other.example/foo?x=1", "/foo/?x=1"),
        ] {
            for method in [Method::GET, Method::HEAD] {
                let req = Request::builder()
                    .method(method)
                    .uri(target)
                    .body(Body::empty())
                    .unwrap();
                let res = svc.serve(req).await.unwrap();
                assert_eq!(res.status(), StatusCode::TEMPORARY_REDIRECT, "{target}");
                assert_eq!(res.headers()[header::LOCATION], expected, "{target}");
            }
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn directory_redirect_keeps_a_leading_backslash_encoded() {
    let root = rama_utils::fs::tempdir().unwrap();
    #[expect(
        clippy::join_absolute_paths,
        reason = "backslash is a filename character on Unix"
    )]
    std::fs::create_dir(root.path().join(r"\foo")).unwrap();
    let req = Request::builder()
        .uri(r"//\foo")
        .body(Body::empty())
        .unwrap();
    let res = ServeDir::new(root.path()).serve(req).await.unwrap();
    assert_eq!(res.headers()[header::LOCATION], "/%5Cfoo/");
}

#[tokio::test]
async fn serve_directory_index_without_trailing_slash_redirect() {
    let svc = ServeDir::new("../test-files").with_redirect_to_trailing_slash(false);
    test_serve_directory_index_without_trailing_slash_redirect(svc).await;
}

#[tokio::test]
async fn serve_embedded_directory_index_without_trailing_slash_redirect() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES).with_redirect_to_trailing_slash(false);
    test_serve_directory_index_without_trailing_slash_redirect(svc).await;
}

async fn test_serve_directory_index_without_trailing_slash_redirect(svc: ServeDir) {
    let req = Request::builder().uri("/foo").body(Body::empty()).unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().get(header::LOCATION).is_none());
    assert_eq!(res.headers()[header::CONTENT_TYPE], "text/html");
    let body = body_into_text(res.into_body()).await;
    #[cfg(target_os = "windows")]
    assert_eq!(body, "<b>HTML!</b>\r\n");
    #[cfg(not(target_os = "windows"))]
    assert_eq!(body, "<b>HTML!</b>\n");
}

#[tokio::test]
async fn disabled_trailing_slash_redirect_respects_directory_serve_mode() {
    let svc = ServeDir::new("../test-files")
        .with_directory_serve_mode(DirectoryServeMode::NotFound)
        .with_redirect_to_trailing_slash(false);
    let req = Request::builder().uri("/foo").body(Body::empty()).unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn empty_directory_without_index() {
    let svc = ServeDir::new("..").with_directory_serve_mode(DirectoryServeMode::NotFound);

    let req = Request::new(Body::empty());
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(res.headers().get(header::CONTENT_TYPE).is_none());

    let body = body_into_text(res.into_body()).await;
    assert!(body.is_empty());
}

#[cfg(feature = "html")]
#[tokio::test]
async fn serve_directory_as_file_tree() {
    use rama_http_types::BodyExtractExt as _;

    let svc =
        ServeDir::new("../test-files").with_directory_serve_mode(DirectoryServeMode::HtmlFileList);

    let req = Request::new(Body::empty());
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/html; charset=utf-8");

    let payload = res.into_body().try_into_string().await.unwrap();
    assert!(payload.contains("Directory listing for"));
    assert!(payload.contains("hello.txt"));
    assert!(payload.contains("index.html"));
}

#[tokio::test]
async fn empty_directory_without_index_no_information_leak() {
    let svc = ServeDir::new("..").with_directory_serve_mode(DirectoryServeMode::NotFound);

    let req = Request::builder()
        .uri("/test-files")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(res.headers().get(header::CONTENT_TYPE).is_none());

    let body = body_into_text(res.into_body()).await;
    assert!(body.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_file_is_not_served() {
    let root = rama_utils::fs::tempdir().unwrap();
    let outside = rama_utils::fs::tempdir().unwrap();
    let secret_path = outside.path().join("secret.txt");
    std::fs::write(&secret_path, "secret").unwrap();
    std::os::unix::fs::symlink(&secret_path, root.path().join("link.txt")).unwrap();

    let svc = ServeDir::new(root.path());
    let req = Request::builder()
        .uri("/link.txt")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[cfg(unix)]
#[tokio::test]
async fn try_call_returns_symlink_permission_error() {
    let root = rama_utils::fs::tempdir().unwrap();
    let outside = rama_utils::fs::tempdir().unwrap();
    let secret_path = outside.path().join("secret.txt");
    std::fs::write(&secret_path, "secret").unwrap();
    std::os::unix::fs::symlink(&secret_path, root.path().join("link.txt")).unwrap();

    let svc = ServeDir::new(root.path());
    let req = Request::builder()
        .uri("/link.txt")
        .body(Body::empty())
        .unwrap();
    let err = svc
        .try_call(req)
        .await
        .expect_err("try_call should expose the symlink policy I/O error");

    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_root_is_served() {
    // The configured root may itself be a symlink (e.g. a blue-green
    // `current -> releases/N` deploy); the default RejectAll must still serve
    // content beneath it — only request-supplied components are policed.
    let real_root = rama_utils::fs::tempdir().unwrap();
    std::fs::write(real_root.path().join("file.txt"), "hello").unwrap();
    let link_parent = rama_utils::fs::tempdir().unwrap();
    let symlinked_root = link_parent.path().join("root-link");
    std::os::unix::fs::symlink(real_root.path(), &symlinked_root).unwrap();

    let svc = ServeDir::new(&symlinked_root);
    let req = Request::builder()
        .uri("/file.txt")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_into_text(res.into_body()).await, "hello");
}

#[cfg(unix)]
#[tokio::test]
async fn servefile_symlinked_target_is_served() {
    // ServeFile points at an operator-chosen file; serving it is correct even
    // under the default RejectAll if that file is a symlink (e.g.
    // `latest.log -> 2026-06-19.log`), since there is no request-driven traversal.
    let dir = rama_utils::fs::tempdir().unwrap();
    let target = dir.path().join("2026-06-19.log");
    std::fs::write(&target, "log-line").unwrap();
    let link = dir.path().join("latest.log");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let svc = ServeFile::new(link);
    let req = Request::builder().uri("/").body(Body::empty()).unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_into_text(res.into_body()).await, "log-line");
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_file_can_be_served_with_final_component_policy() {
    let root = rama_utils::fs::tempdir().unwrap();
    let outside = rama_utils::fs::tempdir().unwrap();
    let secret_path = outside.path().join("secret.txt");
    std::fs::write(&secret_path, "secret").unwrap();
    std::os::unix::fs::symlink(&secret_path, root.path().join("link.txt")).unwrap();

    let svc =
        ServeDir::new(root.path()).with_symlink_policy(ServeDirSymlinkPolicy::AllowFinalComponent);
    let req = Request::builder()
        .uri("/link.txt")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_into_text(res.into_body()).await, "secret");
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_directory_component_is_not_served() {
    let root = rama_utils::fs::tempdir().unwrap();
    let outside = rama_utils::fs::tempdir().unwrap();
    let secret_path = outside.path().join("secret.txt");
    std::fs::write(&secret_path, "secret").unwrap();
    std::os::unix::fs::symlink(outside.path(), root.path().join("linked")).unwrap();

    let svc = ServeDir::new(root.path());
    let req = Request::builder()
        .uri("/linked/secret.txt")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_directory_component_is_not_served_with_final_component_policy() {
    let root = rama_utils::fs::tempdir().unwrap();
    let outside = rama_utils::fs::tempdir().unwrap();
    let secret_path = outside.path().join("secret.txt");
    std::fs::write(&secret_path, "secret").unwrap();
    std::os::unix::fs::symlink(outside.path(), root.path().join("linked")).unwrap();

    let svc =
        ServeDir::new(root.path()).with_symlink_policy(ServeDirSymlinkPolicy::AllowFinalComponent);
    let req = Request::builder()
        .uri("/linked/secret.txt")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_directory_component_can_be_served_with_allow_all_policy() {
    let root = rama_utils::fs::tempdir().unwrap();
    let outside = rama_utils::fs::tempdir().unwrap();
    let secret_path = outside.path().join("secret.txt");
    std::fs::write(&secret_path, "secret").unwrap();
    std::os::unix::fs::symlink(outside.path(), root.path().join("linked")).unwrap();

    let svc = ServeDir::new(root.path()).with_symlink_policy(ServeDirSymlinkPolicy::AllowAll);
    let req = Request::builder()
        .uri("/linked/secret.txt")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_into_text(res.into_body()).await, "secret");
}

async fn body_into_text<B>(body: B) -> String
where
    B: StreamingBody<Data = rama_core::bytes::Bytes, Error: Into<rama_core::error::BoxError>>
        + Unpin,
{
    let bytes = body.collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn access_cjk_percent_encoded_uri_path() {
    let svc = ServeDir::new("../test-files");
    test_access_cjk_percent_encoded_uri_path(svc).await;
}

#[tokio::test]
async fn access_cjk_percent_encoded_uri_path_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_access_cjk_percent_encoded_uri_path(svc).await;
}

async fn test_access_cjk_percent_encoded_uri_path(svc: ServeDir) {
    // percent encoding present of 你好世界.txt
    let cjk_filename_encoded = "%E4%BD%A0%E5%A5%BD%E4%B8%96%E7%95%8C.txt";

    let req = Request::builder()
        .uri(format!("/{cjk_filename_encoded}"))
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/plain");
}

#[tokio::test]
async fn access_space_percent_encoded_uri_path() {
    let svc = ServeDir::new("../test-files");
    test_access_space_percent_encoded_uri_path(svc).await;
}

#[tokio::test]
async fn access_space_percent_encoded_uri_path_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_access_space_percent_encoded_uri_path(svc).await;
}

async fn test_access_space_percent_encoded_uri_path(svc: ServeDir) {
    let encoded_filename = "filename%20with%20space.txt";

    let req = Request::builder()
        .uri(format!("/{encoded_filename}"))
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/plain");
}

#[tokio::test]
async fn range_applicability() {
    test_range_applicability(ServeDir::new("../rama-http")).await;
    test_range_applicability(ServeDir::new_embedded(include_dir!("$CARGO_MANIFEST_DIR"))).await;
    test_range_applicability(ServeFile::new("../rama-http/README.md")).await;
}

async fn test_range_applicability(
    svc: impl Service<Request, Output = Response, Error = Infallible>,
) {
    let request = || Request::builder().uri("/README.md");
    let full = svc
        .serve(request().body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(full.status(), StatusCode::OK);
    let (full_parts, full_body) = full.into_parts();
    let full_body = full_body.collect().await.unwrap().to_bytes();
    let etag = &full_parts.headers[header::ETAG];

    for range in ["ByTeS=0-1", "bytes=9999999-", "bytes=bad", "bytes=0-1,3-4"] {
        let req = request()
            .method(Method::HEAD)
            .header(header::RANGE, range)
            .header(header::IF_RANGE, etag.clone())
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{range}");
        assert_eq!(*res.headers(), full_parts.headers, "{range}");
        assert!(
            res.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
    }

    for range in ["items=0-1", "BYTES-OTHER=custom,start/end"] {
        let req = request()
            .header(header::RANGE, range)
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{range}");
        assert_eq!(*res.headers(), full_parts.headers, "{range}");
        assert_eq!(
            res.into_body().collect().await.unwrap().to_bytes(),
            full_body
        );
    }

    let req = request()
        .header(header::RANGE, "ByTeS=1-2")
        .header(header::IF_RANGE, etag.clone())
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        res.headers()[header::CONTENT_RANGE],
        format!("bytes 1-2/{}", full_body.len())
    );
    assert_eq!(res.headers()[header::CONTENT_LENGTH], "2");
    assert_eq!(res.headers()[header::ETAG], *etag);
    assert_eq!(
        res.into_body().collect().await.unwrap().to_bytes(),
        full_body.slice(1..3)
    );

    let req = request()
        .header(header::RANGE, "invalid unit=0-1")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        res.headers()[header::CONTENT_RANGE],
        format!("bytes */{}", full_body.len())
    );

    for method in [Method::HEAD, Method::GET] {
        for (name, value, expected) in [
            (
                header::IF_NONE_MATCH,
                etag.clone(),
                StatusCode::NOT_MODIFIED,
            ),
            (
                header::IF_MATCH,
                HeaderValue::from_static("\"different\""),
                StatusCode::PRECONDITION_FAILED,
            ),
        ] {
            let req = request()
                .method(method.clone())
                .header(header::RANGE, "bytes=0-1")
                .header(name, value)
                .body(Body::empty())
                .unwrap();
            let res = svc.serve(req).await.unwrap();
            assert_eq!(res.status(), expected, "{method}");
            assert!(!res.headers().contains_key(header::CONTENT_RANGE));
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
async fn read_partial_empty() {
    let svc = ServeDir::new("../test-files");
    test_read_partial_empty(svc).await;
}

#[tokio::test]
async fn read_partial_empty_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_read_partial_empty(svc).await;
}

async fn test_read_partial_empty(svc: ServeDir) {
    // no int-range is satisfiable for a zero-length representation
    for range in ["bytes=0-", "bytes=0-0", "bytes=-0"] {
        let req = Request::builder()
            .uri("/empty.txt")
            .header("Range", range)
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE, "{range}");
        assert_eq!(res.headers()["content-range"], "bytes */0", "{range}");
    }

    // a suffix of an empty representation is the whole (empty) representation
    let req = Request::builder()
        .uri("/empty.txt")
        .header("Range", "bytes=-5")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().get(header::CONTENT_RANGE).is_none());
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert!(body.is_empty());
}

#[tokio::test]
async fn read_partial_in_bounds() {
    let svc = ServeDir::new("../rama-http");
    test_read_partial_in_bounds(svc).await;
}

#[tokio::test]
async fn read_partial_in_bounds_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_read_partial_in_bounds(svc).await;
}

async fn test_read_partial_in_bounds(svc: ServeDir) {
    let bytes_start_incl = 9;
    let bytes_end_incl = 1023;

    let req = Request::builder()
        .uri("/README.md")
        .header(
            "Range",
            format!("bytes={bytes_start_incl}-{bytes_end_incl}"),
        )
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    let file_contents = std::fs::read("../rama-http/README.md").unwrap();
    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        res.headers()["content-length"],
        (bytes_end_incl - bytes_start_incl + 1).to_string()
    );
    assert!(
        res.headers()["content-range"]
            .to_str()
            .unwrap()
            .starts_with(&format!(
                "bytes {}-{}/{}",
                bytes_start_incl,
                bytes_end_incl,
                file_contents.len()
            ))
    );
    assert_eq!(res.headers()["content-type"], "text/markdown");

    let body = res.into_body().collect().await.unwrap().to_bytes();
    let source = Bytes::from(file_contents[bytes_start_incl..=bytes_end_incl].to_vec());
    assert_eq!(body, source);
}

#[tokio::test]
async fn read_partial_accepts_out_of_bounds_range() {
    let svc = ServeDir::new("../rama-http");
    test_read_partial_accepts_out_of_bounds_range(svc).await;
}

#[tokio::test]
async fn read_partial_accepts_out_of_bounds_range_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_read_partial_accepts_out_of_bounds_range(svc).await;
}

async fn test_read_partial_accepts_out_of_bounds_range(svc: ServeDir) {
    let bytes_start_incl = 0;
    let bytes_end_excl = 9999999;
    let requested_len = bytes_end_excl - bytes_start_incl;

    let req = Request::builder()
        .uri("/README.md")
        .header(
            "Range",
            format!("bytes={}-{}", bytes_start_incl, requested_len - 1),
        )
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    let file_contents = std::fs::read("../rama-http/README.md").unwrap();
    assert_eq!(
        res.headers()["content-range"],
        &format!(
            "bytes 0-{}/{}",
            file_contents.len() - 1,
            file_contents.len()
        )
    )
}

#[tokio::test]
async fn if_range_gates_partial_content() {
    let svc = ServeDir::new("../rama-http");
    test_if_range_gates_partial_content(svc).await;
}

#[tokio::test]
async fn if_range_gates_partial_content_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_if_range_gates_partial_content(svc).await;
}

async fn test_if_range_gates_partial_content(svc: ServeDir) {
    let req = Request::builder()
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    let etag = res.headers()[header::ETAG].clone();
    let last_modified = res.headers()[header::LAST_MODIFIED].clone();
    let weak_etag = HeaderValue::try_from(format!("W/{}", etag.to_str().unwrap())).unwrap();
    let full_len = res.into_body().collect().await.unwrap().to_bytes().len();

    for (if_range, expected) in [
        (etag, StatusCode::PARTIAL_CONTENT),
        // a date cannot rule out a second change within its second (RFC 9110 §8.8.2.2)
        (last_modified, StatusCode::OK),
        (HeaderValue::from_static("\"other\""), StatusCode::OK),
        // a weak entity-tag never matches: If-Range uses strong comparison
        (weak_etag, StatusCode::OK),
        (
            HeaderValue::from_static("Fri, 09 Aug 1996 14:21:40 GMT"),
            StatusCode::OK,
        ),
        // a date must match Last-Modified exactly, not merely be newer
        (
            HeaderValue::from_static("Fri, 31 Dec 9999 23:59:59 GMT"),
            StatusCode::OK,
        ),
        (HeaderValue::from_static("garbage"), StatusCode::OK),
    ] {
        let req = Request::builder()
            .uri("/README.md")
            .header(header::RANGE, "bytes=0-1")
            .header(header::IF_RANGE, if_range.clone())
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert_eq!(res.status(), expected, "{if_range:?}");
        let has_content_range = res.headers().contains_key(header::CONTENT_RANGE);
        let body_len = res.into_body().collect().await.unwrap().to_bytes().len();
        if expected == StatusCode::OK {
            assert!(!has_content_range, "{if_range:?}");
            assert_eq!(body_len, full_len, "{if_range:?}");
        } else {
            assert_eq!(body_len, 2, "{if_range:?}");
        }
    }
}

#[tokio::test]
async fn if_range_date_is_ambiguous_within_its_second() {
    let dir = rama_utils::fs::tempdir().unwrap();
    let path = dir.path().join("data.txt");
    let second = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(60);
    let write = |body: &str, nanos| {
        std::fs::write(&path, body).unwrap();
        let modified = UNIX_EPOCH
            .checked_add(Duration::new(second, nanos))
            .unwrap();
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(FileTimes::new().set_modified(modified))
            .unwrap();
    };
    let svc = ServeDir::new(dir.path());
    let get = |if_range: Option<HeaderValue>| {
        let mut req = Request::builder()
            .uri("/data.txt")
            .header(header::RANGE, "bytes=4-");
        if let Some(if_range) = if_range {
            req = req.header(header::IF_RANGE, if_range);
        }
        svc.serve(req.body(Body::empty()).unwrap())
    };

    write("old-body", 100_000_000);
    let old = get(None).await.unwrap();
    let old_date = old.headers()[header::LAST_MODIFIED].clone();
    let old_etag = old.headers()[header::ETAG].clone();

    // a second version within the same second keeps the Last-Modified date
    write("new-data", 800_000_000);
    let new = get(Some(old_date.clone())).await.unwrap();
    assert_eq!(new.headers()[header::LAST_MODIFIED], old_date);
    assert_eq!(new.status(), StatusCode::OK);
    assert_eq!(body_into_text(new.into_body()).await, "new-data");

    let new = get(Some(old_etag)).await.unwrap();
    assert_eq!(new.status(), StatusCode::OK);
    let new_etag = new.headers()[header::ETAG].clone();
    let new = get(Some(new_etag)).await.unwrap();
    assert_eq!(new.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(body_into_text(new.into_body()).await, "data");
}

#[tokio::test]
async fn read_partial_errs_on_garbage_header() {
    let svc = ServeDir::new("../rama-http");
    test_read_partial_errs_on_garbage_header(svc).await;
}

#[tokio::test]
async fn read_partial_errs_on_garbage_header_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_read_partial_errs_on_garbage_header(svc).await;
}

async fn test_read_partial_errs_on_garbage_header(svc: ServeDir) {
    let req = Request::builder()
        .uri("/README.md")
        .header("Range", "bad_format")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    let file_contents = std::fs::read("../rama-http/README.md").unwrap();
    assert_eq!(
        res.headers()["content-range"],
        &format!("bytes */{}", file_contents.len())
    );
    assert!(
        res.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
}

#[tokio::test]
async fn read_partial_errs_on_bad_range() {
    let svc = ServeDir::new("../rama-http");
    test_read_partial_errs_on_bad_range(svc).await;
}

#[tokio::test]
async fn read_partial_errs_on_bad_range_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_read_partial_errs_on_bad_range(svc).await;
}

async fn test_read_partial_errs_on_bad_range(svc: ServeDir) {
    let req = Request::builder()
        .uri("/README.md")
        .header("Range", "bytes=-1-15")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    let file_contents = std::fs::read("../rama-http/README.md").unwrap();
    assert_eq!(
        res.headers()["content-range"],
        &format!("bytes */{}", file_contents.len())
    )
}

#[tokio::test]
async fn multipart_range_on_empty_file_can_be_ignored() {
    let svc = ServeDir::new("../test-files").with_ignore_multi_range_requests(true);
    for range in ["bytes=0-0,-5", "bytes=0-,0-"] {
        let req = Request::builder()
            .uri("/empty.txt")
            .header(header::RANGE, range)
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{range}");
        assert!(
            res.headers().get(header::CONTENT_RANGE).is_none(),
            "{range}"
        );
    }
}

#[tokio::test]
async fn multipart_range_can_be_ignored() {
    let svc = ServeDir::new("../rama-http").with_ignore_multi_range_requests(true);
    test_multipart_range_can_be_ignored(svc).await;
}

#[tokio::test]
async fn multipart_range_can_be_ignored_for_embedded_files() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES).with_ignore_multi_range_requests(true);
    test_multipart_range_can_be_ignored(svc).await;
}

async fn test_multipart_range_can_be_ignored(svc: ServeDir) {
    let req = Request::builder()
        .uri("/README.md")
        .header(header::RANGE, "bytes=0-0,2-2")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    let file_contents = std::fs::read("../rama-http/README.md").unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()[header::CONTENT_LENGTH],
        file_contents.len().to_string()
    );
    assert!(res.headers().get(header::CONTENT_RANGE).is_none());
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), file_contents.as_slice());
}

#[tokio::test]
async fn multipart_range_ignore_is_consistent_for_head() {
    let svc = ServeDir::new("../rama-http").with_ignore_multi_range_requests(true);
    let req = Request::builder()
        .method(Method::HEAD)
        .uri("/README.md")
        .header(header::RANGE, "bytes=0-0,2-2")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    let file_contents = std::fs::read("../rama-http/README.md").unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()[header::CONTENT_LENGTH],
        file_contents.len().to_string()
    );
    assert!(res.headers().get(header::CONTENT_RANGE).is_none());
    assert!(res.into_body().frame().await.is_none());
}

#[tokio::test]
async fn multipart_range_ignore_applies_before_semantic_validation() {
    let svc = ServeDir::new("../rama-http").with_ignore_multi_range_requests(true);
    for range in ["bytes=0-2,1-3", "bytes=3-1,5-6"] {
        let req = Request::builder()
            .uri("/README.md")
            .header(header::RANGE, range)
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        assert_eq!(res.status(), StatusCode::OK, "range: {range}");
        assert!(res.headers().get(header::CONTENT_RANGE).is_none());
    }
}

#[tokio::test]
async fn multipart_range_ignore_keeps_other_range_errors() {
    let svc = ServeDir::new("../rama-http").with_ignore_multi_range_requests(true);
    for range in ["bad_format", "bytes=999999999-"] {
        let req = Request::builder()
            .uri("/README.md")
            .header(header::RANGE, range)
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        assert_eq!(
            res.status(),
            StatusCode::RANGE_NOT_SATISFIABLE,
            "range: {range}"
        );
    }
}

#[tokio::test]
async fn multipart_range_valid_returns_multipart_error_body() {
    let svc = ServeDir::new("../rama-http");
    test_multipart_range_returns_multipart_error_body(svc, "bytes=0-0,2-2").await;
}

#[tokio::test]
async fn multipart_range_valid_returns_multipart_error_body_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_multipart_range_returns_multipart_error_body(svc, "bytes=0-0,2-2").await;
}

#[tokio::test]
async fn multipart_range_overlap_returns_multipart_error_body() {
    let svc = ServeDir::new("../rama-http");
    test_multipart_range_returns_multipart_error_body(svc, "bytes=0-2,1-3").await;
}

#[tokio::test]
async fn multipart_range_overlap_returns_multipart_error_body_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_multipart_range_returns_multipart_error_body(svc, "bytes=0-2,1-3").await;
}

async fn test_multipart_range_returns_multipart_error_body(svc: ServeDir, range: &'static str) {
    let req = Request::builder()
        .uri("/README.md")
        .header("Range", range)
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    let file_contents = std::fs::read("../rama-http/README.md").unwrap();
    assert_eq!(
        res.headers()["content-range"],
        &format!("bytes */{}", file_contents.len())
    );
    assert!(res.headers().get(header::CONTENT_TYPE).is_none());
    assert!(res.headers().get(header::CONTENT_ENCODING).is_none());
    assert_eq!(
        body_into_text(res.into_body()).await,
        "Cannot serve multipart range requests"
    );
}

#[tokio::test]
async fn range_error_does_not_keep_precompressed_representation_headers() {
    let svc = ServeDir::new("../test-files").with_precompressed_gzip();
    let req = Request::builder()
        .uri("/precompressed.txt")
        .header(header::ACCEPT_ENCODING, "gzip")
        .header(header::RANGE, "bad_format")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert!(res.headers().get(header::CONTENT_TYPE).is_none());
    assert!(res.headers().get(header::CONTENT_ENCODING).is_none());
}

#[tokio::test]
async fn accept_encoding_identity() {
    let svc = ServeDir::new("../rama-http");
    test_accept_encoding_identity(svc).await;
}

#[tokio::test]
async fn accept_encoding_identity_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_accept_encoding_identity(svc).await;
}

async fn test_accept_encoding_identity(svc: ServeDir) {
    let req = Request::builder()
        .uri("/README.md")
        .header("Accept-Encoding", "identity")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    // Identity encoding should not be included in the response headers
    assert!(res.headers().get("content-encoding").is_none());
}

#[tokio::test]
async fn last_modified() {
    let svc = ServeDir::new("../rama-http");
    test_last_modified(svc).await;
}

#[tokio::test]
async fn last_modified_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_last_modified(svc).await;
}

async fn test_last_modified(svc: ServeDir) {
    let req = Request::builder()
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let last_modified = res
        .headers()
        .get(header::LAST_MODIFIED)
        .expect("Missing last modified header!");

    // -- If-Modified-Since

    let svc_clone = svc.clone();
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_MODIFIED_SINCE, last_modified)
        .body(Body::empty())
        .unwrap();

    let res = svc_clone.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
    assert!(res.into_body().frame().await.is_none());

    let svc_clone = svc.clone();
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_MODIFIED_SINCE, "Fri, 09 Aug 1996 14:21:40 GMT")
        .body(Body::empty())
        .unwrap();

    let res = svc_clone.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let readme_content = std::fs::read("../rama-http/README.md").unwrap();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), &readme_content);

    // -- If-Unmodified-Since

    let svc_clone = svc.clone();
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_UNMODIFIED_SINCE, last_modified)
        .body(Body::empty())
        .unwrap();

    let res = svc_clone.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), &readme_content);

    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_UNMODIFIED_SINCE, "Fri, 09 Aug 1996 14:21:40 GMT")
        .body(Body::empty())
        .unwrap();

    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::PRECONDITION_FAILED);
    assert!(res.into_body().frame().await.is_none());
}

#[tokio::test]
async fn with_fallback_svc() {
    let svc = ServeDir::new("..");
    test_with_fallback_svc(svc).await;
}

#[tokio::test]
async fn with_fallback_svc_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_with_fallback_svc(svc).await;
}

async fn test_with_fallback_svc(svc: ServeDir) {
    async fn fallback(req: Request) -> Result<Response, Infallible> {
        Ok(Response::new(Body::from(format!(
            "from fallback {}",
            req.uri().path_or_root()
        ))))
    }

    let svc = svc.fallback(service_fn(fallback));

    let req = Request::builder()
        .uri("/doesnt-exist")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);

    let body = body_into_text(res.into_body()).await;
    assert_eq!(body, "from fallback /doesnt-exist");
}

#[tokio::test]
async fn with_fallback_serve_file() {
    let svc = ServeDir::new("..").fallback(ServeFile::new("../README.md"));

    let req = Request::builder()
        .uri("/doesnt-exist")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/markdown");

    let body = body_into_text(res.into_body()).await;

    let contents = std::fs::read_to_string("../README.md").unwrap();
    assert_eq!(body, contents);
}

#[tokio::test]
async fn method_not_allowed() {
    let svc = ServeDir::new("../rama-http");
    test_method_not_allowed(svc).await;
}

#[tokio::test]
async fn method_not_allowed_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_method_not_allowed(svc).await;
}

async fn test_method_not_allowed(svc: ServeDir) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(res.headers()[ALLOW], "GET,HEAD");
}

#[tokio::test]
async fn calling_fallback_on_not_allowed() {
    async fn fallback(req: Request) -> Result<Response, Infallible> {
        Ok(Response::new(Body::from(format!(
            "from fallback {}",
            req.uri().path_or_root()
        ))))
    }

    let svc = ServeDir::new("..")
        .with_call_fallback_on_method_not_allowed(true)
        .fallback(service_fn(fallback));

    let req = Request::builder()
        .method(Method::POST)
        .uri("/doesnt-exist")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);

    let body = body_into_text(res.into_body()).await;
    assert_eq!(body, "from fallback /doesnt-exist");
}

#[tokio::test]
async fn method_not_allowed_without_fallback() {
    let svc = ServeDir::new("..").with_call_fallback_on_method_not_allowed(true);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(res.headers()[ALLOW], "GET,HEAD");
}

#[tokio::test]
async fn with_fallback_svc_and_not_append_index_html_on_directories() {
    async fn fallback(req: Request) -> Result<Response, Infallible> {
        Ok(Response::new(Body::from(format!(
            "from fallback {}",
            req.uri().path_or_root()
        ))))
    }

    let svc = ServeDir::new("..")
        .with_directory_serve_mode(DirectoryServeMode::NotFound)
        .fallback(service_fn(fallback));

    let req = Request::builder().uri("/").body(Body::empty()).unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);

    let body = body_into_text(res.into_body()).await;
    assert_eq!(body, "from fallback /");
}

#[tokio::test]
async fn calls_fallback_on_invalid_paths() {
    async fn fallback<T>(_: T) -> Result<Response, Infallible> {
        let mut res = Response::new(Body::empty());
        res.headers_mut()
            .insert("from-fallback", "1".parse().unwrap());
        Ok(res)
    }

    let svc = ServeDir::new("..").fallback(service_fn(fallback));

    let req = Request::builder()
        .uri("/weird_%c3%28_path")
        .body(Body::empty())
        .unwrap();

    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.headers()["from-fallback"], "1");
}

// https://github.com/tower-rs/tower-http/issues/573
#[tokio::test]
async fn calls_fallback_on_invalid_filenames() {
    async fn fallback<T>(_: T) -> Result<Response<Body>, Infallible> {
        let mut res = Response::new(Body::empty());
        res.headers_mut()
            .insert("from-fallback", "1".parse().unwrap());
        Ok(res)
    }

    let svc = ServeDir::new("..").fallback(service_fn(fallback));

    let req = Request::builder()
        .uri("/invalid|path")
        .body(Body::empty())
        .unwrap();

    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.headers()["from-fallback"], "1");
}

#[tokio::test]
async fn calls_fallback_on_null() {
    async fn fallback<T>(_: T) -> Result<Response<Body>, Infallible> {
        let mut res = Response::new(Body::empty());
        res.headers_mut()
            .insert("from-fallback", "1".parse().unwrap());
        Ok(res)
    }

    let svc = ServeDir::new("..").fallback(service_fn(fallback));

    let req = Request::builder()
        .uri("/invalid-path%00")
        .body(Body::empty())
        .unwrap();

    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.headers()["from-fallback"], "1");
}

#[tokio::test]
async fn not_found_on_nul_filename_for_get_and_head() {
    test_not_found_on_invalid_filename("/invalid-path%00").await;
}

#[cfg(unix)]
#[tokio::test]
async fn not_found_on_too_long_filename_for_get_and_head() {
    // exceeds the 255 byte name limit of common unix filesystems
    test_not_found_on_invalid_filename(&format!("/{}", "a".repeat(300))).await;
}

async fn test_not_found_on_invalid_filename(uri: &str) {
    async fn fallback<T>(_: T) -> Result<Response, Infallible> {
        let mut res = Response::new(Body::empty());
        res.headers_mut()
            .insert("from-fallback", "1".parse().unwrap());
        Ok(res)
    }

    for method in [Method::GET, Method::HEAD] {
        let request = || {
            Request::builder()
                .method(method.clone())
                .uri(uri)
                .body(Body::empty())
                .unwrap()
        };

        let svc = ServeDir::new("../test-files");
        let res = svc.serve(request()).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{method} {uri}");
        let res = svc.try_call(request()).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{method} {uri}");

        let svc = ServeDir::new("../test-files").fallback(service_fn(fallback));
        let res = svc.serve(request()).await.unwrap();
        assert_eq!(res.headers()["from-fallback"], "1", "{method} {uri}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn precompressed_variant_with_too_long_name_falls_back_to_uncompressed() {
    let dir = rama_utils::fs::tempdir().unwrap();
    // 254 bytes fits the 255 byte name limit, the `.gz` variant does not
    let name = format!("{}.txt", "a".repeat(250));
    std::fs::write(dir.path().join(&name), "plain").unwrap();
    let svc = ServeDir::new(dir.path()).with_precompressed_gzip();

    for method in [Method::GET, Method::HEAD] {
        let req = Request::builder()
            .method(method.clone())
            .uri(format!("/{name}"))
            .header("Accept-Encoding", "gzip")
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();

        assert_eq!(res.status(), StatusCode::OK, "{method}");
        assert!(
            res.headers().get(header::CONTENT_ENCODING).is_none(),
            "{method}"
        );
        assert_eq!(res.headers()["content-length"], "5", "{method}");
        let expected = if method == Method::HEAD { "" } else { "plain" };
        assert_eq!(body_into_text(res.into_body()).await, expected, "{method}");
    }
}

// --- Regression test for tower-rs/tower-http#664 ----------------------------
//
// `Accept-Encoding: identity` must NOT trigger the precompressed fallback
// path that strips the file's existing extension. Without this guard a
// request for `/foo.foobar` would silently turn into a request for `/foo`,
// which is plainly wrong: the client asked for a specific file.

#[tokio::test]
async fn identity_encoding_does_not_strip_extension() {
    let svc = ServeDir::new("../test-files");
    test_identity_encoding_does_not_strip_extension(svc, Method::GET).await;
}

#[tokio::test]
async fn identity_encoding_does_not_strip_extension_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_identity_encoding_does_not_strip_extension(svc, Method::GET).await;
}

#[tokio::test]
async fn identity_encoding_does_not_strip_extension_head_request() {
    let svc = ServeDir::new("../test-files");
    test_identity_encoding_does_not_strip_extension(svc, Method::HEAD).await;
}

#[tokio::test]
async fn identity_encoding_does_not_strip_extension_head_request_embedded() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    let svc = ServeDir::new_embedded(EMBEDDED_FILES);
    test_identity_encoding_does_not_strip_extension(svc, Method::HEAD).await;
}

async fn test_identity_encoding_does_not_strip_extension(svc: ServeDir, method: Method) {
    let req = Request::builder()
        .method(method)
        .uri("/hello.txt.foobar")
        .header("Accept-Encoding", "identity")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

// --- Vary: Accept-Encoding when precompressed variants are configured ------
//
// Per RFC 9110 §12.5.3, a response that *could have* varied with
// `Accept-Encoding` must advertise `Vary: Accept-Encoding`, even if this
// particular response happened to be uncompressed.

#[tokio::test]
async fn precompressed_response_includes_vary_header() {
    let svc = ServeDir::new("../test-files").with_precompressed_gzip();

    let req = Request::builder()
        .uri("/precompressed.txt")
        .header("Accept-Encoding", "gzip")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.headers()["content-encoding"], "gzip");
    assert_eq!(res.headers()["vary"], "accept-encoding");
}

#[tokio::test]
async fn no_vary_header_without_precompressed_serving() {
    let svc = ServeDir::new("../test-files");

    let req = Request::builder()
        .uri("/precompressed.txt")
        .header("Accept-Encoding", "gzip")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().get("vary").is_none());
}

#[tokio::test]
async fn vary_header_present_when_precompressed_configured_but_fallback_to_uncompressed() {
    let svc = ServeDir::new("../test-files").with_precompressed_gzip();

    let req = Request::builder()
        .uri("/precompressed.txt")
        .header("Accept-Encoding", "br")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert!(res.headers().get("content-encoding").is_none());
    assert_eq!(res.headers()["vary"], "accept-encoding");
}

#[tokio::test]
async fn vary_header_present_when_precompressed_configured_but_no_accept_encoding() {
    let svc = ServeDir::new("../test-files").with_precompressed_gzip();

    let req = Request::builder()
        .uri("/precompressed.txt")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert!(res.headers().get("content-encoding").is_none());
    assert_eq!(res.headers()["vary"], "accept-encoding");
}

#[tokio::test]
async fn precompressed_head_request_includes_vary_header() {
    let svc = ServeDir::new("../test-files").with_precompressed_gzip();

    let req = Request::builder()
        .uri("/precompressed.txt")
        .method(Method::HEAD)
        .header("Accept-Encoding", "gzip")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.headers()["content-encoding"], "gzip");
    assert_eq!(res.headers()["vary"], "accept-encoding");
}

// --- Trailing slash on file paths (tower-rs/tower-http#678) ----------------
//
// A trailing slash means "directory" — when the underlying path is a file
// (or does not exist) the request must 404, not silently serve the file.

#[tokio::test]
async fn not_found_when_file_requested_with_trailing_slash() {
    let svc = ServeDir::new("../test-files");

    let req = Request::builder()
        .uri("/index.html/")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(res.headers().get(header::CONTENT_TYPE).is_none());

    let body = body_into_text(res.into_body()).await;
    assert!(body.is_empty());
}

#[tokio::test]
async fn file_requested_with_trailing_slash_with_fallback() {
    async fn fallback(req: Request) -> Result<Response, Infallible> {
        Ok(Response::new(Body::from(format!(
            "from fallback {}",
            req.uri().path_or_root()
        ))))
    }

    let svc = ServeDir::new("../test-files").fallback(service_fn(fallback));

    let req = Request::builder()
        .uri("/index.html/")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    let body = body_into_text(res.into_body()).await;
    assert_eq!(body, "from fallback /index.html/");
}

#[tokio::test]
async fn directory_with_trailing_slash_appends_index_html() {
    let svc = ServeDir::new("../test-files");

    let req = Request::builder().uri("/foo/").body(Body::empty()).unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/html");
    let body = body_into_text(res.into_body()).await;
    #[cfg(target_os = "windows")]
    assert_eq!(body, "<b>HTML!</b>\r\n");
    #[cfg(not(target_os = "windows"))]
    assert_eq!(body, "<b>HTML!</b>\n");
}

#[tokio::test]
async fn root_with_trailing_slash_serves_index_html() {
    let svc = ServeDir::new("../test-files");

    let req = Request::builder().uri("/").body(Body::empty()).unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/html");
    let body = body_into_text(res.into_body()).await;
    #[cfg(target_os = "windows")]
    assert_eq!(body, "<b>HTML!</b>\r\n");
    #[cfg(not(target_os = "windows"))]
    assert_eq!(body, "<b>HTML!</b>\n");
}

// --- html_as_default_extension (tower-rs/tower-http#519) -------------------
//
// When enabled, a bare-name request (no extension) that doesn't resolve to
// an existing file gets `.html` appended before opening.

#[tokio::test]
async fn html_as_default_extension_serves_html_file() {
    let svc = ServeDir::new("../test-files").with_html_as_default_extension(true);

    let req = Request::builder().uri("/page").body(Body::empty()).unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/html");

    let body = body_into_text(res.into_body()).await;
    #[cfg(target_os = "windows")]
    assert_eq!(body, "<b>page</b>\r\n");
    #[cfg(not(target_os = "windows"))]
    assert_eq!(body, "<b>page</b>\n");
}

#[tokio::test]
async fn html_as_default_extension_not_found_when_html_missing() {
    let svc = ServeDir::new("../test-files").with_html_as_default_extension(true);

    let req = Request::builder()
        .uri("/nonexistent")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn html_as_default_extension_does_not_apply_when_extension_present() {
    let svc = ServeDir::new("../test-files").with_html_as_default_extension(true);

    let req = Request::builder()
        .uri("/precompressed.txt")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/plain");
}

#[cfg(windows)]
fn verify_windows_device(name: &str, is_positive: bool) {
    use std::fs::OpenOptions;
    use std::os::windows::io::AsRawHandle;

    // Declaration matches the kernel32 prototype `DWORD GetFileType(HANDLE)` (`fileapi.h`).
    unsafe extern "system" {
        fn GetFileType(hFile: *mut std::ffi::c_void) -> u32;
    }
    const FILE_TYPE_CHAR: u32 = 0x0002;

    let file_res = OpenOptions::new().read(true).open(name);
    if let Ok(file) = file_res {
        let handle = file.as_raw_handle();
        // SAFETY: `GetFileType` reads no caller memory and needs a valid file handle:
        // `handle` belongs to `file`, which stays open for the call.
        let file_type = unsafe { GetFileType(handle) };
        if is_positive {
            assert_eq!(
                file_type, FILE_TYPE_CHAR,
                "Expected Windows to treat {name:?} as a system character device",
            );
        } else {
            assert_ne!(
                file_type, FILE_TYPE_CHAR,
                "Expected Windows NOT to treat {name:?} as a system character device",
            );
        }
    }
}

#[test]
fn test_is_reserved_dos_name() {
    use rama_utils::fs::is_reserved_device_name;

    let positives = [
        "CON",
        "con",
        "Con",
        "PRN",
        "Prn",
        "AUX",
        "aux",
        "NUL",
        "nul",
        "CONIN$",
        "conin$",
        "CONOUT$",
        "ConOut$",
        "COM0",
        "com0",
        "Com0",
        "COM1",
        "com9",
        "Com3",
        "COM¹",
        "com³",
        "LPT0",
        "lpt0",
        "Lpt0",
        "LPT1",
        "lpt9",
        "Lpt3",
        "LPT¹",
        "lpt²",
        "CON.txt",
        "con.anything",
        "AUX.tar.gz",
        "NUL.",
        "COM1:",
        "com9.ext:",
        "CON ",
        "CON  ",
        "NUL  .txt",
        "CON\t",
        "CON\n",
        "CON\r",
        "CON \t",
        "CON\x0B",
    ];

    for name in positives {
        assert!(is_reserved_device_name(name), "Expected true for {name:?}",);

        #[cfg(windows)]
        verify_windows_device(name, true);
    }

    let negatives = [
        "C0N",
        "PRN1",
        "AUX42",
        "NULL",
        "CONIN",
        "CONOUT",
        "COM10",
        "LPT42",
        "COMa",
        "LPTb",
        "safe.txt",
        "index.html",
        "aux-file.js",
        "contact.html",
    ];

    for name in negatives {
        assert!(
            !is_reserved_device_name(name),
            "Expected false for {name:?}",
        );

        #[cfg(windows)]
        verify_windows_device(name, false);
    }
}

#[test]
fn test_build_and_validate_path_reserved_dos_names() {
    use super::{HiddenPathFilter, ServeVariant};
    use std::path::Path;

    let variant = ServeVariant::Directory {
        serve_mode: DirectoryServeMode::AppendIndexHtml,
        redirect_to_trailing_slash: true,
        html_as_default_extension: false,
    };
    let base = Path::new("/base");

    let reserved = ["/CON", "/CON.txt", "/com0", "/com1", "/com¹", "/CONIN$"];

    for path in reserved {
        let result = variant.build_and_validate_path(
            &DirSource::Filesystem(base.into()),
            rama_net::uri::PathRef::from_raw_str(path),
            &HiddenPathFilter::default(),
        );
        if cfg!(windows) {
            assert!(result.is_none(), "Expected None for path: {path}");
        } else {
            assert!(result.is_some(), "Expected Some for path: {path}");
        }
    }
}

#[tokio::test]
async fn etag_is_set_on_response() {
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    let etag = res
        .headers()
        .get(header::ETAG)
        .expect("missing ETag header");
    let etag_str = etag.to_str().unwrap();
    // Strong ETag format: a quoted, non-weak opaque value.
    assert!(etag_str.starts_with('"'));
    assert!(etag_str.ends_with('"'));
    assert!(!etag_str.starts_with("W/"));
    assert!(etag_str.contains('-'));
}

#[tokio::test]
async fn if_none_match_returns_304() {
    let svc = ServeDir::new("../rama-http");

    let req = Request::builder()
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let etag = res.headers().get(header::ETAG).unwrap().clone();
    let last_modified = res.headers().get(header::LAST_MODIFIED).unwrap().clone();

    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_NONE_MATCH, &etag)
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
    // RFC 9110 §15.4.5: 304 must include the validators.
    assert_eq!(res.headers().get(header::ETAG).unwrap(), &etag);
    assert_eq!(
        res.headers().get(header::LAST_MODIFIED).unwrap(),
        &last_modified
    );
    assert!(res.into_body().frame().await.is_none());
}

#[tokio::test]
async fn if_none_match_with_non_matching_etag_returns_200() {
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_NONE_MATCH, "\"not-a-real-etag\"")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn if_none_match_wildcard_returns_304() {
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_NONE_MATCH, "*")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn if_match_with_matching_etag_succeeds() {
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let etag = res.headers().get(header::ETAG).unwrap().clone();

    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_MATCH, etag)
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn if_match_with_non_matching_etag_returns_412() {
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_MATCH, "\"not-a-real-etag\"")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn if_none_match_takes_precedence_over_if_modified_since() {
    // Per RFC 9110 §13.2.2, If-None-Match takes precedence over If-Modified-Since.
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let etag = res.headers().get(header::ETAG).unwrap().clone();

    // Matching If-None-Match plus a very old If-Modified-Since (which alone would be 200):
    // If-None-Match wins → 304.
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_NONE_MATCH, etag)
        .header(header::IF_MODIFIED_SINCE, "Fri, 09 Aug 1996 14:21:40 GMT")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn if_match_takes_precedence_over_if_unmodified_since() {
    // Per RFC 9110 §13.2.2, If-Match takes precedence over If-Unmodified-Since.
    // Non-matching If-Match (would 412) plus a far-future If-Unmodified-Since (would pass):
    // If-Match wins → 412.
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_MATCH, "\"not-a-real-etag\"")
        .header(header::IF_UNMODIFIED_SINCE, "Sun, 01 Jan 2100 00:00:00 GMT")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn if_none_match_weak_comparison() {
    // Weak comparison: `W/"etag"` should match `"etag"` for If-None-Match.
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let etag = res
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let weak_etag = format!("W/{etag}");
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_NONE_MATCH, &weak_etag)
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn if_match_strong_comparison_rejects_weak_etag() {
    // Strong comparison: `W/"etag"` must NOT match `"etag"` for If-Match.
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let etag = res
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let weak_etag = format!("W/{etag}");
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_MATCH, &weak_etag)
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn if_none_match_multiple_etags() {
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    let etag = res
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // One matching tag among several should still produce 304.
    let multi = format!("\"bogus\", {etag}, \"also-bogus\"");
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_NONE_MATCH, &multi)
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn if_match_wildcard_succeeds() {
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_MATCH, "*")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn etag_on_head_request() {
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .method(Method::HEAD)
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().get(header::ETAG).is_some());
}

#[tokio::test]
async fn if_modified_since_304_includes_etag() {
    let svc = ServeDir::new("../rama-http");
    let req = Request::builder()
        .uri("/README.md")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    let last_modified = res.headers().get(header::LAST_MODIFIED).unwrap().clone();
    let etag = res.headers().get(header::ETAG).unwrap().clone();

    // A time-based 304 should also carry the ETag.
    let req = Request::builder()
        .uri("/README.md")
        .header(header::IF_MODIFIED_SINCE, &last_modified)
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(res.headers().get(header::ETAG).unwrap(), &etag);
    assert_eq!(
        res.headers().get(header::LAST_MODIFIED).unwrap(),
        &last_modified
    );
}

const HIDDEN_URIS: [&str; 10] = [
    "/.env",
    "/.git/config",
    "/.git/",
    "/.git",
    "/.git/index.html",
    "/a/.secret/b",
    "/%2Eenv",
    "/%2egit/config",
    "/a/%2Esecret/b",
    "/.well-known/.private",
];

fn hidden_entries_root() -> TempDir {
    let root = rama_utils::fs::tempdir().unwrap();
    let path = root.path();
    for dir in [".git", "a/.secret", ".well-known/acme-challenge"] {
        std::fs::create_dir_all(path.join(dir)).unwrap();
    }
    for (file, contents) in [
        ("public.txt", "public"),
        (".env", "secret"),
        (".git/config", "secret"),
        (".git/index.html", "secret"),
        ("a/.secret/b", "secret"),
        (".well-known/acme-challenge/token", "token"),
        (".well-known/security.txt", "contact"),
        (".well-known/.private", "secret"),
    ] {
        std::fs::write(path.join(file), contents).unwrap();
    }
    root
}

const HIDDEN_ENTRIES_EMBEDDED: Dir<'static> = Dir::new(
    "",
    &[
        DirEntry::File(EmbeddedFile::new("public.txt", b"public")),
        DirEntry::File(EmbeddedFile::new(".env", b"secret")),
        DirEntry::File(EmbeddedFile::new(".env.gz", b"secret")),
        DirEntry::Dir(Dir::new(
            ".git",
            &[
                DirEntry::File(EmbeddedFile::new(".git/config", b"secret")),
                DirEntry::File(EmbeddedFile::new(".git/index.html", b"secret")),
            ],
        )),
        DirEntry::Dir(Dir::new(
            "a",
            &[DirEntry::Dir(Dir::new(
                "a/.secret",
                &[DirEntry::File(EmbeddedFile::new("a/.secret/b", b"secret"))],
            ))],
        )),
        DirEntry::Dir(Dir::new(
            ".well-known",
            &[
                DirEntry::File(EmbeddedFile::new(".well-known/security.txt", b"contact")),
                DirEntry::File(EmbeddedFile::new(".well-known/.private", b"secret")),
            ],
        )),
    ],
);

async fn get(svc: &ServeDir, uri: &str) -> (StatusCode, String) {
    get_with_headers(svc, uri, &[]).await
}

async fn get_with_headers(
    svc: &ServeDir,
    uri: &str,
    headers: &[(header::HeaderName, &str)],
) -> (StatusCode, String) {
    let mut req = Request::builder().uri(uri);
    for (name, value) in headers {
        req = req.header(name, *value);
    }
    let res = svc.serve(req.body(Body::empty()).unwrap()).await.unwrap();
    let status = res.status();
    (status, body_into_text(res.into_body()).await)
}

async fn assert_hidden_uris_not_found(svc: &ServeDir) {
    for uri in HIDDEN_URIS {
        let (status, body) = get(svc, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "uri: {uri}");
        assert!(!body.contains("secret"), "uri: {uri}");

        let req = Request::builder()
            .method(Method::HEAD)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "HEAD uri: {uri}");
    }
}

#[tokio::test]
async fn hidden_entries_are_not_served() {
    let root = hidden_entries_root();
    let svc = ServeDir::new(root.path());

    assert_hidden_uris_not_found(&svc).await;
    assert_eq!(
        get(&svc, "/public.txt").await,
        (StatusCode::OK, "public".to_owned())
    );
}

#[tokio::test]
async fn hidden_entries_are_not_served_embedded() {
    let svc = ServeDir::new_embedded(HIDDEN_ENTRIES_EMBEDDED);

    for uri in ["/.env", "/.git/config", "/a/.secret/b", "/%2Eenv", "/.git/"] {
        let (status, body) = get(&svc, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "uri: {uri}");
        assert!(!body.contains("secret"), "uri: {uri}");
    }
    assert_eq!(
        get(&svc, "/public.txt").await,
        (StatusCode::OK, "public".to_owned())
    );
    assert_eq!(
        get(&svc, "/.well-known/security.txt").await,
        (StatusCode::OK, "contact".to_owned())
    );
    assert_eq!(
        get(&svc, "/.well-known/.private").await.0,
        StatusCode::NOT_FOUND
    );

    let svc = svc.with_allowed_hidden_kinds(ServeDirHiddenKinds::DOT_PREFIXED);
    assert_eq!(
        get(&svc, "/.env").await,
        (StatusCode::OK, "secret".to_owned())
    );
}

#[tokio::test]
async fn hidden_entries_are_handed_to_the_fallback() {
    async fn fallback(_: Request) -> Result<Response, Infallible> {
        Ok(Response::new(Body::from("fallback")))
    }

    let root = hidden_entries_root();
    let svc = ServeDir::new(root.path()).fallback(service_fn(fallback));
    let req = Request::builder().uri("/.env").body(Body::empty()).unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_into_text(res.into_body()).await, "fallback");
}

#[tokio::test]
async fn well_known_is_served_by_default() {
    let root = hidden_entries_root();
    let svc = ServeDir::new(root.path());

    assert_eq!(
        get(&svc, "/.well-known/acme-challenge/token").await,
        (StatusCode::OK, "token".to_owned())
    );
    assert_eq!(
        get(&svc, "/.well-known/security.txt").await,
        (StatusCode::OK, "contact".to_owned())
    );
}

#[tokio::test]
async fn allowed_hidden_kinds_serve_dot_prefixed_entries() {
    let root = hidden_entries_root();
    let svc = ServeDir::new(root.path())
        .with_allowed_hidden_kinds(ServeDirHiddenKinds::DOT_PREFIXED)
        .with_redirect_to_trailing_slash(false);

    for uri in HIDDEN_URIS {
        let (status, body) = get(&svc, uri).await;
        assert_eq!(status, StatusCode::OK, "uri: {uri}");
        assert_eq!(body, "secret", "uri: {uri}");
    }
}

#[tokio::test]
async fn allowed_hidden_names_are_served() {
    let root = hidden_entries_root();

    let svc = ServeDir::new(root.path()).with_allow_hidden_name(".git");
    assert_eq!(
        get(&svc, "/.git/config").await,
        (StatusCode::OK, "secret".to_owned())
    );
    assert_eq!(get(&svc, "/.env").await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        get(&svc, "/.well-known/security.txt").await.0,
        StatusCode::OK
    );

    let svc = ServeDir::new(root.path()).with_allowed_hidden_names([".env"]);
    assert_eq!(
        get(&svc, "/.env").await,
        (StatusCode::OK, "secret".to_owned())
    );
    assert_eq!(get(&svc, "/.git/config").await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        get(&svc, "/.well-known/security.txt").await.0,
        StatusCode::NOT_FOUND
    );

    let svc = ServeDir::new(root.path()).with_allowed_hidden_names(Vec::<Box<str>>::new());
    assert_eq!(
        get(&svc, "/.well-known/security.txt").await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn precompressed_sibling_of_hidden_entry_is_not_served() {
    let root = hidden_entries_root();
    std::fs::write(root.path().join(".env.gz"), "secret").unwrap();
    let svc = ServeDir::new(root.path()).with_precompressed_gzip();
    let embedded = ServeDir::new_embedded(HIDDEN_ENTRIES_EMBEDDED).with_precompressed_gzip();

    for svc in [&svc, &embedded] {
        for uri in ["/.env", "/.env.gz", "/%2Eenv"] {
            let (status, body) =
                get_with_headers(svc, uri, &[(header::ACCEPT_ENCODING, "gzip")]).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "uri: {uri}");
            assert!(!body.contains("secret"), "uri: {uri}");
        }
    }
}

#[cfg(feature = "html")]
#[tokio::test]
async fn hidden_entries_are_omitted_from_directory_listing() {
    let root = hidden_entries_root();
    let svc =
        ServeDir::new(root.path()).with_directory_serve_mode(DirectoryServeMode::HtmlFileList);
    let embedded = ServeDir::new_embedded(HIDDEN_ENTRIES_EMBEDDED)
        .with_directory_serve_mode(DirectoryServeMode::HtmlFileList);

    for svc in [&svc, &embedded] {
        let (status, listing) = get(svc, "/").await;
        assert_eq!(status, StatusCode::OK);
        assert!(listing.contains("public.txt"), "{listing}");
        assert!(listing.contains(".well-known"), "{listing}");
        assert!(!listing.contains(".env"), "{listing}");
        assert!(!listing.contains(".git"), "{listing}");

        let (status, listing) = get(svc, "/a/").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!listing.contains(".secret"), "{listing}");

        let (status, listing) = get(svc, "/.well-known/").await;
        assert_eq!(status, StatusCode::OK);
        assert!(listing.contains("security.txt"), "{listing}");
        assert!(!listing.contains(".private"), "{listing}");
    }

    let svc = svc.with_allowed_hidden_kinds(ServeDirHiddenKinds::DOT_PREFIXED);
    let (status, listing) = get(&svc, "/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(listing.contains(".env"), "{listing}");
    assert!(listing.contains(".git"), "{listing}");
}

#[tokio::test]
async fn servefile_serves_a_hidden_target() {
    let root = hidden_entries_root();
    let svc = ServeFile::new(root.path().join(".env"));
    let req = Request::builder().uri("/").body(Body::empty()).unwrap();
    let res = svc.serve(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_into_text(res.into_body()).await, "secret");
}

#[cfg(windows)]
#[tokio::test]
async fn windows_hidden_attribute_is_not_served() {
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;

    let root = hidden_entries_root();
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .attributes(FILE_ATTRIBUTE_HIDDEN)
        .open(root.path().join("thumbs.db"))
        .unwrap()
        .write_all(b"secret")
        .unwrap();

    let svc = ServeDir::new(root.path());
    assert_eq!(get(&svc, "/thumbs.db").await.0, StatusCode::NOT_FOUND);

    let svc = svc.with_allowed_hidden_kinds(ServeDirHiddenKinds::HIDDEN_ATTRIBUTE);
    assert_eq!(
        get(&svc, "/thumbs.db").await,
        (StatusCode::OK, "secret".to_owned())
    );
}

/// The 8.3 short name of `path`, e.g. `GIT~1` for `.git`.
#[cfg(windows)]
fn windows_short_name(path: &std::path::Path) -> String {
    let output = std::process::Command::new("cmd")
        .args([
            "/D",
            "/C",
            "for %I in (\"%RAMA_SHORT_NAME_PATH%\") do @echo %~snxI",
        ])
        .env("RAMA_SHORT_NAME_PATH", path)
        .output()
        .unwrap();
    assert!(output.status.success(), "short name lookup for {path:?}");
    let name = String::from_utf8(output.stdout).unwrap().trim().to_owned();
    assert!(
        !name.is_empty() && !name.starts_with('.'),
        "{path:?} has no usable short name: {name:?}"
    );
    name
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "requires an NTFS temp dir with 8.3 name creation enabled"]
async fn windows_short_name_does_not_alias_hidden_entries() {
    let root = hidden_entries_root();
    std::fs::write(root.path().join(".config.gz"), "secret").unwrap();
    let env = windows_short_name(&root.path().join(".env"));
    let git = windows_short_name(&root.path().join(".git"));
    let compressed = windows_short_name(&root.path().join(".config.gz"));
    let compressed_stem = compressed
        .rsplit_once('.')
        .map_or(compressed.as_str(), |(stem, _)| stem)
        .to_owned();

    let svc = ServeDir::new(root.path())
        .with_precompressed_gzip()
        .with_directory_serve_mode(DirectoryServeMode::AppendIndexHtml);
    for uri in [
        format!("/{env}"),
        format!("/{git}/config"),
        format!("/{git}/"),
        format!("/{compressed_stem}"),
    ] {
        let (status, body) =
            get_with_headers(&svc, &uri, &[(header::ACCEPT_ENCODING, "gzip")]).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "uri: {uri}");
        assert!(!body.contains("secret"), "uri: {uri}");
    }
}

#[tokio::test]
async fn small_and_large_files_serve_whole_and_ranged() {
    let dir = rama_utils::fs::tempdir().unwrap();
    for (name, len) in [
        ("small.bin", 1000_usize),
        ("below-cutoff.bin", 128 * 1024 - 1),
        ("at-cutoff.bin", 128 * 1024),
        ("above-cutoff.bin", 128 * 1024 + 1),
        ("large.bin", 200_000),
    ] {
        let contents: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        std::fs::write(dir.path().join(name), &contents).unwrap();
        let svc = ServeDir::new(dir.path());

        let req = Request::builder()
            .uri(format!("/{name}"))
            .body(Body::empty())
            .unwrap();
        let res = svc.serve(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{name}");
        assert_eq!(
            res.headers()[header::CONTENT_LENGTH],
            len.to_string(),
            "{name}"
        );
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, contents, "{name}");

        for (range, start, end) in [
            ("bytes=0-9".to_owned(), 0, 9),
            (
                format!("bytes={}-{}", len / 2, len / 2 + 9),
                len / 2,
                len / 2 + 9,
            ),
            ("bytes=-10".to_owned(), len - 10, len - 1),
            (format!("bytes={}-", len - 10), len - 10, len - 1),
        ] {
            let req = Request::builder()
                .uri(format!("/{name}"))
                .header(header::RANGE, &range)
                .body(Body::empty())
                .unwrap();
            let res = svc.serve(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT, "{name}: {range}");
            assert_eq!(res.headers()[header::CONTENT_LENGTH], "10");
            assert_eq!(
                res.headers()[header::CONTENT_RANGE],
                format!("bytes {start}-{end}/{len}")
            );
            let body = res.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, contents[start..=end], "{name}: {range}");
        }
    }
}

#[cfg(feature = "html")]
#[tokio::test]
async fn html_listing_of_double_slash_target_links_stay_paths() {
    use rama_http_types::BodyExtractExt as _;

    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    for svc in [
        ServeDir::new("../test-files"),
        ServeDir::new_embedded(EMBEDDED_FILES),
    ] {
        let svc = svc.with_directory_serve_mode(DirectoryServeMode::HtmlFileList);
        for target in ["//a:b/..", "//foo"] {
            let req = Request::builder().uri(target).body(Body::empty()).unwrap();
            let res = svc.serve(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{target}");
            let payload = res.into_body().try_into_string().await.unwrap();
            assert!(payload.contains("Directory listing for"), "{target}");
            assert!(!payload.contains(r#"href="//"#), "{target}: {payload}");
        }
    }
}

#[derive(Debug, Extension)]
struct FallbackMarker;

#[tokio::test]
async fn fallback_sees_the_original_request() {
    async fn fallback(req: Request) -> Result<Response, Infallible> {
        assert!(req.extensions().get_ref::<FallbackMarker>().is_some());
        assert_eq!(req.headers()["x-original"], "kept");
        assert_eq!(req.headers()[header::RANGE], "bytes=0-1");
        Ok(Response::new(Body::from("fallback")))
    }

    let svc = ServeDir::new("../test-files").fallback(service_fn(fallback));
    for uri in ["/not-found", "/does/../not-exist.txt"] {
        let req = Request::builder()
            .uri(uri)
            .header("x-original", "kept")
            .header(header::RANGE, "bytes=0-1")
            .body(Body::empty())
            .unwrap();
        req.extensions().insert(FallbackMarker);
        let res = svc.try_call(req).await.unwrap();
        assert_eq!(body_into_text(res.into_body()).await, "fallback", "{uri}");
    }
}

#[cfg(feature = "compression")]
const ACCEPT_ENCODING_TABLE: [&str; 6] = [
    "*",
    "*;q=0",
    "identity;q=0",
    "gzip;q=0, *",
    "br;q=0.5, gzip;q=0.5",
    "gzip, identity;q=0",
];

/// Status, `Content-Encoding` and `Vary` of a response, for negotiation comparisons.
#[cfg(feature = "compression")]
fn negotiation_outcome<B>(res: &Response<B>) -> (StatusCode, Option<String>, Option<String>) {
    let header = |name| {
        res.headers()
            .get(name)
            .map(|value: &HeaderValue| value.to_str().unwrap().to_owned())
    };
    (
        res.status(),
        header(header::CONTENT_ENCODING),
        header(header::VARY),
    )
}

#[cfg(feature = "compression")]
async fn compression_layer_outcome(
    accept_encoding: &str,
    enforce_not_acceptable: bool,
) -> (StatusCode, Option<String>, Option<String>) {
    use crate::layer::compression::{Compression, predicate::Always};

    let svc = Compression::new(service_fn(async |_req: Request| {
        Ok::<_, Infallible>(
            Response::builder()
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from("Test file"))
                .unwrap(),
        )
    }))
    .with_gzip(true)
    .with_br(true)
    .with_deflate(false)
    .with_zstd(false)
    .with_enforce_not_acceptable(enforce_not_acceptable)
    .with_compress_predicate(Always);
    let req = Request::builder()
        .header(header::ACCEPT_ENCODING, accept_encoding)
        .body(Body::empty())
        .unwrap();
    negotiation_outcome(&svc.serve(req).await.unwrap())
}

#[cfg(feature = "compression")]
async fn serve_dir_negotiation_matches_compression_layer(
    svc: ServeDir,
    enforce_not_acceptable: bool,
) {
    for accept_encoding in ACCEPT_ENCODING_TABLE {
        let req = Request::builder()
            .uri("/precompressed.txt")
            .header(header::ACCEPT_ENCODING, accept_encoding)
            .body(Body::empty())
            .unwrap();
        let served = negotiation_outcome(&svc.serve(req).await.unwrap());
        let layer = compression_layer_outcome(accept_encoding, enforce_not_acceptable).await;
        assert_eq!(served, layer, "accept-encoding: {accept_encoding}");
    }
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn precompressed_negotiation_matches_compression_layer() {
    const EMBEDDED_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/../test-files");
    for svc in [
        ServeDir::new("../test-files"),
        ServeDir::new_embedded(EMBEDDED_FILES),
    ] {
        let svc = svc.with_precompressed_gzip().with_precompressed_br();
        serve_dir_negotiation_matches_compression_layer(svc.clone(), false).await;
        serve_dir_negotiation_matches_compression_layer(
            svc.with_enforce_not_acceptable(true),
            true,
        )
        .await;
    }
}

#[tokio::test]
async fn strict_encoding_negotiation_precedes_conditionals_and_varies_on_identity() {
    const EMBEDDED_FILES: Dir = Dir::new(
        "",
        &[DirEntry::File(
            EmbeddedFile::new("precompressed.txt", b"file").with_metadata(
                rama_utils::include_dir::Metadata::new(
                    Duration::ZERO,
                    Duration::ZERO,
                    Duration::ZERO,
                ),
            ),
        )],
    );
    for svc in [
        ServeDir::new("../test-files"),
        ServeDir::new_embedded(EMBEDDED_FILES),
    ] {
        let svc = svc.with_enforce_not_acceptable(true);
        for method in [Method::GET, Method::HEAD] {
            for (encoding, conditional, expected) in [
                ("identity", false, StatusCode::OK),
                ("identity", true, StatusCode::NOT_MODIFIED),
                ("*;q=0", false, StatusCode::NOT_ACCEPTABLE),
                ("*;q=0", true, StatusCode::NOT_ACCEPTABLE),
            ] {
                let mut request = Request::builder()
                    .method(method.clone())
                    .uri("/precompressed.txt")
                    .header(header::ACCEPT_ENCODING, encoding);
                if conditional {
                    request = request.header(header::IF_NONE_MATCH, "*");
                }
                let response = svc
                    .serve(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected);
                assert_eq!(response.headers()[header::VARY], "accept-encoding");
            }
        }
    }
}

/// Asserts that HEAD answers what GET answers for `uri`, minus the content.
async fn assert_head_matches_get<S>(svc: &S, uri: &str, accept_encoding: Option<&str>)
where
    S: Service<Request, Output = Response, Error = Infallible>,
{
    let request = |method| {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(accept_encoding) = accept_encoding {
            builder = builder.header(header::ACCEPT_ENCODING, accept_encoding);
        }
        builder.body(Body::empty()).unwrap()
    };
    let head = svc.serve(request(Method::HEAD)).await.unwrap();
    let get = svc.serve(request(Method::GET)).await.unwrap();
    assert_eq!(head.status(), get.status(), "{uri}");
    assert_eq!(
        head.headers().get(header::CONTENT_ENCODING),
        get.headers().get(header::CONTENT_ENCODING),
        "{uri}"
    );
    let head_length = head.headers().get(header::CONTENT_LENGTH).cloned();
    let get_status = get.status();
    let body = get.into_body().collect().await.unwrap().to_bytes();
    if get_status == StatusCode::OK {
        assert_eq!(
            head_length,
            Some(HeaderValue::from(body.len())),
            "{uri}: HEAD content-length"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn head_resolves_like_get_on_the_filesystem() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = rama_utils::fs::tempdir().unwrap();
    let path = root.path();
    std::fs::create_dir_all(path.join("d/index.html")).unwrap();
    std::fs::create_dir_all(path.join("a.txt.gz")).unwrap();
    std::fs::write(path.join("a.txt"), "plain a").unwrap();
    std::fs::write(path.join("secret.txt"), "secret").unwrap();
    std::fs::set_permissions(
        path.join("secret.txt"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let unreadable = File::open(path.join("secret.txt")).is_err();

    let svc = ServeDir::new(path).with_precompressed_gzip();
    if unreadable {
        assert_head_matches_get(&svc, "/secret.txt", None).await;
    }
    assert_head_matches_get(&svc, "/d/", None).await;
    assert_head_matches_get(&svc, "/d/index.html", None).await;
    assert_head_matches_get(&svc, "/a.txt", Some("gzip")).await;

    let req = Request::builder()
        .uri("/a.txt")
        .header(header::ACCEPT_ENCODING, "gzip")
        .body(Body::empty())
        .unwrap();
    let res = svc.serve(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().get(header::CONTENT_ENCODING).is_none());
    assert_eq!(body_into_text(res.into_body()).await, "plain a");

    let single = ServeFile::new(path.join("d"));
    assert_head_matches_get(&single, "/", None).await;
    let res = single
        .serve(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn head_resolves_like_get_on_embedded_sources() {
    const EMBEDDED: Dir<'static> = Dir::new(
        "",
        &[
            DirEntry::File(EmbeddedFile::new("a.txt", b"plain a")),
            DirEntry::Dir(Dir::new("a.txt.gz", &[])),
            DirEntry::Dir(Dir::new(
                "d",
                &[DirEntry::Dir(Dir::new(
                    "d/index.html",
                    &[DirEntry::File(EmbeddedFile::new("d/index.html/x", b"x"))],
                ))],
            )),
        ],
    );
    let svc = ServeDir::new_embedded(EMBEDDED).with_precompressed_gzip();
    assert_head_matches_get(&svc, "/d/", None).await;
    assert_head_matches_get(&svc, "/d/index.html", None).await;
    assert_head_matches_get(&svc, "/a.txt", Some("gzip")).await;
    let res = svc
        .serve(Request::builder().uri("/d/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}
