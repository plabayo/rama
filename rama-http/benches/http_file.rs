#![allow(clippy::unwrap_used, reason = "benchmark fixtures fail fast")]
use divan::{Bencher, black_box};
use rama_http::{
    Request,
    convert::http_file::{Encoder, HttpFile},
};

#[global_allocator]
static ALLOC: divan::AllocProfiler = divan::AllocProfiler::system();

fn main() {
    divan::main()
}

const REQUEST: &str = "### Create\nPOST https://example.org/items\nContent-Type: application/json\nAccept: */*\n\n{\"id\":1}\n";

#[divan::bench(args=[1,100,10000])]
fn collection(b: Bencher, n: usize) {
    let s = REQUEST.repeat(n);
    b.counter(divan::counter::BytesCount::of_str(&s))
        .bench_local(|| HttpFile::parse(black_box(&s)).unwrap());
}

#[divan::bench(args=[64,65536,1048576])]
fn body(b: Bencher, n: usize) {
    let s = format!("{REQUEST}{}", "a".repeat(n));
    b.counter(divan::counter::BytesCount::of_str(&s))
        .bench_local(|| HttpFile::parse(black_box(&s)).unwrap());
}

#[divan::bench(args=[false,true])]
fn resolve(b: Bencher, template: bool) {
    let s = if template {
        "@base=https://example.org\nPOST {{base}}/items\nX-Test: {{base}}\n\n{{base}}"
    } else {
        REQUEST
    };
    let f = HttpFile::parse(s).unwrap();
    b.bench_local(|| f.resolve(black_box(&f.requests()[0]), |_| None).unwrap());
}

#[divan::bench]
fn encode(b: Bencher) {
    let (p, _) = Request::builder()
        .method("POST")
        .uri("https://example.org/items")
        .header("Accept", "*/*")
        .body(())
        .unwrap()
        .into_parts();
    let mut buf = Vec::new();
    b.bench_local(|| {
        buf.clear();
        Encoder::new(&mut buf)
            .write_request(black_box(&p), b"hello")
            .unwrap();
        black_box(&buf);
    });
}

#[divan::bench]
fn nested_variables(b: Bencher) {
    let s = format!(
        "@root = https://example.org\n@base = {{{{root}}}}/v1\nPOST {{{{base}}}}/items\n\n{}",
        "{{base}} ".repeat(512)
    );
    let f = HttpFile::parse(&s).unwrap();
    b.bench_local(|| f.resolve(black_box(&f.requests()[0]), |_| None).unwrap());
}

#[divan::bench]
fn continued_target(b: Bencher) {
    let s = format!(
        "GET https://example.org\r\n  ?a=b\r\n{}\r\n",
        "  &x=abc\r\n".repeat(256)
    );
    b.bench_local(|| HttpFile::parse(black_box(&s)).unwrap());
}

#[divan::bench]
fn crlf_collection(b: Bencher) {
    let s = REQUEST.replace('\n', "\r\n").repeat(100);
    b.counter(divan::counter::BytesCount::of_str(&s))
        .bench_local(|| HttpFile::parse(black_box(&s)).unwrap());
}

#[divan::bench(args=[1,100,10000])]
fn minimal(b: Bencher, n: usize) {
    let s = "GET https://example.org/\n###\n".repeat(n);
    b.counter(divan::counter::BytesCount::of_str(&s))
        .bench_local(|| HttpFile::parse(black_box(&s)).unwrap());
}

#[divan::bench]
fn multiline_body(b: Bencher) {
    let s = format!("{REQUEST}{}", "a repeated line\r\n".repeat(4096));
    b.counter(divan::counter::BytesCount::of_str(&s))
        .bench_local(|| HttpFile::parse(black_box(&s)).unwrap());
}

#[divan::bench]
fn encode_collection(b: Bencher) {
    let r = Request::builder()
        .method("POST")
        .uri("https://example.org/items")
        .header("Accept", "*/*")
        .body(())
        .unwrap();
    let mut buf = Vec::new();
    b.bench_local(|| {
        buf.clear();
        let mut encoder = Encoder::new(&mut buf);
        for _ in 0..100 {
            encoder.write_request(black_box(&r), b"hello").unwrap();
        }
        black_box(&buf);
    });
}

#[divan::bench(args = [0, 1, 2, 3, 8, 32, 256])]
fn headers(b: Bencher, n: usize) {
    let source = format!("GET https://example.org/\n{}", "X-Test: value\n".repeat(n));
    b.counter(divan::counter::BytesCount::of_str(&source))
        .bench_local(|| HttpFile::parse(black_box(&source)).unwrap());
}

#[divan::bench(args = [0, 1, 2, 3, 8, 32])]
fn comments(b: Bencher, n: usize) {
    let source = format!(
        "###\n{}GET https://example.org/\n",
        "# @name example\n".repeat(n)
    )
    .repeat(1000);
    b.counter(divan::counter::BytesCount::of_str(&source))
        .bench_local(|| HttpFile::parse(black_box(&source)).unwrap());
}

#[divan::bench]
fn extension_method(b: Bencher) {
    let source = "A-LONG-CUSTOM-METHOD https://example.org/items HTTP/1.1\n";
    b.bench_local(|| HttpFile::parse(black_box(source)).unwrap());
}

#[divan::bench(args = [1, 1000])]
fn stream_har(b: Bencher, n: usize) {
    use rama_http::{convert::http_file::request_from_har, layer::har::stream::read_requests};
    let entry = r#"{"request":{"method":"GET","url":"https://example.test/items","httpVersion":"HTTP/1.1","cookies":[],"headers":[],"queryString":[],"headersSize":-1,"bodySize":0},"response":{"content":{"text":"skipped"}}}"#;
    let entries = vec![entry; n].join(",");
    let archive = format!(r#"{{"log":{{"entries":[{entries}]}}}}"#);

    b.counter(divan::counter::BytesCount::of_str(&archive))
        .bench_local(|| {
            let mut encoder = Encoder::new(std::io::sink());
            read_requests(black_box(archive.as_bytes()), |_, har| {
                let request = request_from_har(&har)?;
                encoder.write_request(&request, request.body())?;
                Ok(())
            })
            .unwrap()
        });
}
