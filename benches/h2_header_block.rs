#![expect(clippy::unwrap_used, reason = "benchmark fixtures must be valid")]

//! HPACK encode and decode costs of a browser request's HTTP/2 header block.
//!
//! Compare runs with fixed sampling, e.g. `-- --sample-count 200 --sample-size 200`.

use rama::bytes::{BufMut, Bytes, BytesMut};
use rama::http::{
    HeaderMap, HeaderValue, Method,
    proto::{
        ReceivedHeaderValueWhitespace,
        h2::{
            frame::{Head, Headers, Kind, Pseudo, StreamId},
            hpack,
        },
    },
};
use rama::net::uri::Uri;

mod bench_alloc;

fn main() {
    divan::main();
}

const FIELDS: &[(&str, &str)] = &[
    (
        "user-agent",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) \
         Chrome/131.0.0.0 Safari/537.36",
    ),
    ("accept", "*/*"),
    ("accept-language", "en-US,en;q=0.9"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
    (
        "sec-ch-ua",
        "\"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
    ),
    ("sec-ch-ua-mobile", "?0"),
    ("sec-ch-ua-platform", "\"Linux\""),
    ("sec-fetch-site", "same-origin"),
    ("sec-fetch-mode", "no-cors"),
    ("sec-fetch-dest", "script"),
    ("referer", "https://www.example.com/"),
    ("cookie", "session=0123456789abcdef; theme=dark"),
    ("priority", "u=1"),
    ("x-request-id", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"),
];

/// Where a request's field values come from.
#[derive(Clone, Copy)]
enum Values {
    /// Static strings, as an application sets them.
    Static,
    /// Slices of one buffer, as a proxy forwards the fields it parsed.
    Forwarded,
}

/// A browser request; `next` gives the ones after the first their own path and
/// request id, as real traffic has, `None` repeats the first request exactly.
fn request_headers(next: Option<u64>, values: Values) -> Headers {
    let uri: Uri = match next {
        Some(n) => format!("https://www.example.com/assets/app/chunk-{n}.js")
            .parse()
            .unwrap(),
        None => "https://www.example.com/assets/app/main.js?v=20261123&lang=en"
            .parse()
            .unwrap(),
    };
    let mut fields = HeaderMap::with_capacity(FIELDS.len());
    match values {
        Values::Static => {
            for (name, value) in FIELDS {
                fields.append(*name, HeaderValue::from_static(value));
            }
        }
        Values::Forwarded => {
            let block = Bytes::from(FIELDS.iter().map(|(_, value)| *value).collect::<String>());
            let mut start = 0;
            for (name, value) in FIELDS {
                let end = start + value.len();
                let value = HeaderValue::from_maybe_shared(block.slice(start..end)).unwrap();
                fields.append(*name, value);
                start = end;
            }
        }
    }
    if let Some(n) = next {
        let id = HeaderValue::from_str(&format!("{n:032x}")).unwrap();
        fields.insert("x-request-id", id);
    }
    Headers::new(
        StreamId::from(1),
        Pseudo::request(Method::GET, &uri, None),
        fields,
        None,
    )
}

fn encode(encoder: &mut hpack::Encoder, headers: Headers, dst: &mut BytesMut) {
    let mut limited = dst.limit(usize::MAX);
    let continuation = headers.encode(encoder, &mut limited);
    assert!(continuation.is_none());
}

/// The HPACK block of a request as the peer sends it, without its frame head:
/// a fresh table for the first request, a warmed one for the ones after it.
fn block(warm: bool) -> BytesMut {
    const FRAME_HEAD_LEN: usize = 9;
    let mut encoder = hpack::Encoder::default();
    let mut dst = BytesMut::new();
    if warm {
        encode(
            &mut encoder,
            request_headers(None, Values::Static),
            &mut dst,
        );
        dst.clear();
    }
    encode(
        &mut encoder,
        request_headers(None, Values::Static),
        &mut dst,
    );
    dst.split_off(FRAME_HEAD_LEN)
}

/// Encoding the head of a request: the first on a connection, which adds the fields HPACK
/// indexes to the dynamic table, with static values or values a proxy forwards; the same
/// request again on the warmed table; or the next one, with a path and request id of its own.
#[divan::bench(args = ["first", "forwarded", "same", "next"])]
fn hpack_encode(bencher: divan::Bencher, request: &str) {
    let mut warmed = hpack::Encoder::default();
    encode(
        &mut warmed,
        request_headers(None, Values::Static),
        &mut BytesMut::new(),
    );
    let mut n = 0;
    bencher
        .with_inputs(|| {
            n += 1;
            let (fresh, next, values) = match request {
                "first" => (Some(hpack::Encoder::default()), None, Values::Static),
                "forwarded" => (Some(hpack::Encoder::default()), None, Values::Forwarded),
                "same" => (None, None, Values::Static),
                _ => (None, Some(n), Values::Static),
            };
            let headers = request_headers(next, values);
            (fresh, headers, BytesMut::with_capacity(1024))
        })
        .bench_local_values(|(fresh, headers, mut dst)| {
            if let Some(mut encoder) = fresh {
                encode(&mut encoder, headers, &mut dst);
                return (Some(encoder), dst);
            }
            encode(&mut warmed, headers, &mut dst);
            (None, dst)
        });
}

/// Decoding a request head into its fields, each checked for outer whitespace,
/// with a fresh or a warmed table.
#[divan::bench(args = [false, true])]
fn hpack_decode(bencher: divan::Bencher, warm: bool) {
    let frame = block(warm);
    let prelude = block(false);
    bencher
        .with_inputs(|| {
            let mut decoder = hpack::Decoder::new(4096);
            if warm {
                load(prelude.clone(), &mut decoder);
            }
            (decoder, frame.clone())
        })
        .bench_local_values(|(mut decoder, frame)| {
            let headers = load(frame, &mut decoder);
            (decoder, headers)
        });
}

fn load(block: BytesMut, decoder: &mut hpack::Decoder) -> Headers {
    let head = Head::new(Kind::Headers, 0x04, StreamId::from(1));
    let (mut headers, mut src) = Headers::load(head, block).unwrap();
    headers
        .load_hpack(
            &mut src,
            16 << 20,
            usize::MAX,
            decoder,
            ReceivedHeaderValueWhitespace::Trim,
        )
        .unwrap();
    assert!(!headers.is_malformed());
    headers
}
