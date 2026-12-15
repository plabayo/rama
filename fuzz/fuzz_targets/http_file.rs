#![no_main]
#![allow(
    clippy::unwrap_used,
    reason = "a failure to read our own literal export is a fuzz finding"
)]

use libfuzzer_sys::fuzz_target;
use rama::http::{
    Request,
    convert::http_file::{Encoder, HttpFile, Limits, Payload},
};

fuzz_target!(|input: &[u8]| {
    let Ok(source) = std::str::from_utf8(input) else {
        return;
    };
    let limits = Limits::default()
        .with_requests(64)
        .with_expanded_bytes(65536)
        .with_substitutions(256);
    if let Ok(file) = HttpFile::parse_with_limits(source, limits) {
        assert_eq!(file.source(), Some(source));
        for req in file.requests() {
            if let Ok(request) = file.resolve(req, |_| None) {
                let mut out = Encoder::new(Vec::new()).with_sensitive_headers(true);
                let result = match request.body() {
                    Payload::Inline(body) => out.write_request(&request, body.as_bytes()),
                    Payload::External(path) => out.write_external(&request, path),
                };
                if result.is_ok() {
                    let text = String::from_utf8(out.into_inner()).unwrap();
                    let decoded = HttpFile::parse(&text).unwrap();
                    assert_eq!(decoded.requests().len(), 1);
                    let replay = decoded.resolve(&decoded.requests()[0], |_| None).unwrap();
                    assert_eq!(request.method(), replay.method());
                    assert_eq!(request.uri().as_str(), replay.uri().as_str());
                    assert_eq!(request.version(), replay.version());
                    assert_eq!(request.body(), replay.body());
                    let headers = request
                        .headers()
                        .ordered_iter()
                        .filter(|(k, _)| *k != rama::http::header::PROXY_AUTHORIZATION);
                    assert!(headers.eq(replay.headers().ordered_iter()));
                }
            }
        }
    }

    // Fuzz arbitrary captured bodies independently of the parser grammar.
    let request = Request::builder()
        .method("POST")
        .uri("https://example.org/")
        .body(())
        .unwrap();
    let mut out = Encoder::new(Vec::new());
    if out.write_request(&request, input).is_ok() {
        let text = String::from_utf8(out.into_inner()).unwrap();
        let file = HttpFile::parse(&text).unwrap();
        assert_eq!(file.requests().len(), 1);
        let req = file.resolve(&file.requests()[0], |_| None).unwrap();
        assert_eq!(req.body(), &Payload::Inline(source.into()));
    }
});
