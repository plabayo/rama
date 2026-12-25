use super::{DecompressedFrom, Decompression, DecompressionBody, DecompressionLayer};
use crate::{
    body::util::BodyExt as _,
    layer::compression::{MirrorDecompressed, stream::StreamCompressionLayer},
};
use flate2::{
    Compression,
    write::{DeflateEncoder, ZlibEncoder},
};
use rama_core::{
    Layer as _, Service,
    bytes::Bytes,
    error::BoxError,
    extensions::ExtensionsRef as _,
    futures::{FutureExt as _, StreamExt as _, stream},
    service::service_fn,
};
use rama_http_types::{Body, Request, Response, StatusCode, header};
use std::{
    convert::Infallible,
    io::{Read as _, Write},
};

fn encode(plain: &[u8], wrapped: bool) -> Vec<u8> {
    if wrapped {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(plain).unwrap();
        encoder.finish().unwrap()
    } else {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(plain).unwrap();
        encoder.finish().unwrap()
    }
}

async fn response(
    make_body: impl Fn() -> Body + Send + Sync + 'static,
    tolerate: bool,
) -> DecompressionBody<Body> {
    let client = Decompression::new(service_fn(move |_: Request| {
        std::future::ready(Ok::<_, Infallible>(
            Response::builder()
                .header(header::CONTENT_ENCODING, "deflate")
                .body(make_body())
                .unwrap(),
        ))
    }))
    .with_tolerate_decode_errors(tolerate);
    let res = client.serve(Request::new(Body::empty())).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.extensions().get_ref::<DecompressedFrom>(),
        Some(&DecompressedFrom::Deflate)
    );
    assert!(!res.headers().contains_key(header::CONTENT_ENCODING));
    res.into_body()
}

async fn decode(data: Vec<u8>, tolerate: bool) -> Result<Bytes, BoxError> {
    let data = Bytes::from(data);
    Ok(response(move || Body::from(data.clone()), tolerate)
        .await
        .collect()
        .await?
        .to_bytes())
}

#[tokio::test]
async fn deflate_response_accepts_raw_and_zlib() {
    let plain = b"function example() { return 'proxy'; }".repeat(4096);
    for tolerate in [true, false] {
        for wrapped in [false, true] {
            let bytes = decode(encode(&plain, wrapped), tolerate).await.unwrap();
            assert_eq!(
                bytes.len(),
                plain.len(),
                "wrapped={wrapped}, tolerate={tolerate}"
            );
            assert_eq!(bytes, plain);
            assert!(
                decode(encode(b"", wrapped), tolerate)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }
}

#[tokio::test]
async fn incomplete_deflate_at_clean_eof_is_only_tolerated_for_relays() {
    for data in [
        vec![0x78],
        vec![0x78, 0x9c],
        vec![0x78, 0x9c, 0xf3],
        vec![0x78, 0x9c, 0x07],
        vec![0xf3],
        vec![0, 0x02],
    ] {
        decode(data.clone(), false).await.unwrap_err();
        assert!(decode(data, true).await.unwrap().is_empty());
    }

    let plain = vec![b'x'; 65536];
    for wrapped in [true, false] {
        let mut partial = encode(&plain, wrapped);
        partial.truncate(partial.len() / 2);
        decode(partial.clone(), false).await.unwrap_err();
        let prefix = decode(partial, true).await.unwrap();
        assert!(!prefix.is_empty() && prefix.len() < plain.len() && plain.starts_with(&prefix));
    }
}

#[tokio::test]
async fn invalid_deflate_before_output_is_never_tolerated() {
    for data in [
        vec![0x07, 0xff],
        vec![0x78, 0x9c, 0x07, 0, 0],
        b"plain text".to_vec(),
        vec![0x1f, 0x8b, 8, 0],
    ] {
        for tolerate in [true, false] {
            decode(data.clone(), tolerate).await.unwrap_err();
        }
    }
}

const RAW_COLLISION: &[u8] = &[0x78, 1, 0, 0xfe, 0xff, b'A', 3, 0];

fn chunks(wire: Bytes, size: usize) -> impl Iterator<Item = Bytes> {
    (0..wire.len())
        .step_by(size)
        .map(move |start| wire.slice(start..(start + size).min(wire.len())))
}

#[tokio::test]
async fn split_headers_and_retry_survive_pending_empty_frames_and_trailers() {
    // Raw non-final stored block with ignored padding and LEN=1.
    // 78 01 also passes all RFC 1950 header checks.
    for wire in [
        Bytes::from(encode(b"A", true)),
        Bytes::from(encode(b"A", false)),
        Bytes::from_static(RAW_COLLISION),
    ] {
        for tolerate in [true, false] {
            for size in 1..=wire.len() {
                let wire = wire.clone();
                let body = response(
                    move || {
                        let stream = stream::iter(chunks(wire.clone(), size))
                            .flat_map(|chunk| stream::iter([Bytes::new(), chunk]))
                            .then(|chunk| async move {
                                tokio::task::yield_now().await;
                                Ok::<_, Infallible>(chunk)
                            });
                        let mut trailers = crate::HeaderMap::new();
                        trailers.insert("x-test", "ok".parse().unwrap());
                        Body::from_stream(stream).with_trailer_headers(trailers)
                    },
                    tolerate,
                )
                .await;
                let collected = body.collect().await.unwrap();
                assert_eq!(collected.trailers().unwrap()["x-test"], "ok");
                assert_eq!(collected.to_bytes(), "A");
            }
        }
    }
}

#[tokio::test]
async fn deflate_detection_checks_method_window_and_header_checksum() {
    // Like the reported ec bd prefix, 4b ce passes FCHECK but has the wrong CM.
    assert_eq!(decode(vec![0x4b, 0xce, 0, 0], true).await.unwrap(), "ch");
    // The following raw stored blocks use ignored padding bits.
    // 88 1c passes FCHECK and has CM=8 but CINFO=8 is too large.
    let mut stored = vec![0x88, 28, 0, !28, 0xff];
    stored.extend([b'x'; 28]);
    stored.extend([3, 0]);
    assert_eq!(decode(stored, false).await.unwrap(), &[b'x'; 28][..]);
    // Non-final stored block with padding and LEN=2, followed by a final
    // empty block. 78 02 looks like zlib until FCHECK is considered.
    let data = vec![0x78, 2, 0, 0xfd, 0xff, b'o', b'k', 3, 0];
    assert_eq!(decode(data, false).await.unwrap(), "ok");
}

#[tokio::test]
async fn tolerant_deflate_preserves_output_but_never_swallows_transport_errors() {
    // A non-final stored block containing "ok". The next block is invalid.
    let prefix = Bytes::from_static(&[0, 2, 0, 0xfd, 0xff, b'o', b'k']);
    for tolerate in [true, false] {
        let prefix = prefix.clone();
        let mut body = response(
            move || {
                Body::from_stream(stream::iter([
                    Ok::<_, Infallible>(prefix.clone()),
                    Ok(Bytes::from_static(&[0x07])),
                    Ok(Bytes::from_static(b"unread")),
                ]))
            },
            tolerate,
        )
        .await;
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "ok"
        );
        if tolerate {
            assert!(body.frame().await.is_none());
            // Re-polling after a tolerated error must not expose unread input.
            assert!(body.frame().await.is_none());
        } else {
            body.frame().await.unwrap().unwrap_err();
        }
    }

    for n in [1, prefix.len()] {
        let prefix = prefix.slice(..n);
        let mut body = response(
            move || {
                Body::from_stream(
                    stream::iter([Ok(prefix.clone()), Err(std::io::Error::other("transport"))])
                        .then(|item| async move {
                            tokio::task::yield_now().await;
                            item
                        }),
                )
            },
            true,
        )
        .await;
        if n > 1 {
            let frame = body.frame().await.unwrap().unwrap();
            assert_eq!(frame.into_data().unwrap(), "ok");
        }
        let err = body.frame().await.unwrap().unwrap_err();
        assert_eq!(err.to_string(), "transport");
    }
}

#[tokio::test]
async fn zlib_checksum_failure_does_not_restart_as_raw() {
    let mut small = encode(b"hello", true);
    *small.last_mut().unwrap() ^= 1;
    for tolerate in [true, false] {
        decode(small.clone(), tolerate).await.unwrap_err();
    }
    let plain = vec![b'x'; 65536];
    let mut data = encode(&plain, true);
    *data.last_mut().unwrap() ^= 1;
    decode(data.clone(), false).await.unwrap_err();
    let prefix = decode(data, true).await.unwrap();
    assert!(!prefix.is_empty() && plain.starts_with(&prefix));
}

#[tokio::test]
async fn proxy_reencodes_raw_deflate_as_standard_zlib() -> Result<(), BoxError> {
    let plain = b"function example() { return 'proxy'; }".repeat(4096);
    let data = Bytes::from(encode(&plain, false));
    let service = (
        StreamCompressionLayer::new()
            .with_compress_predicate(MirrorDecompressed::new())
            .with_enforce_not_acceptable(false),
        DecompressionLayer::new()
            .with_insert_accept_encoding_header(false)
            .with_tolerate_decode_errors(true),
    )
        .into_layer(service_fn(move |_: Request| {
            std::future::ready(Ok::<_, Infallible>(
                Response::builder()
                    .header(header::CONTENT_ENCODING, "deflate")
                    .header(header::CONTENT_LENGTH, data.len())
                    .body(Body::from(data.clone()))
                    .unwrap(),
            ))
        }));
    let request = Request::builder()
        .header(header::ACCEPT_ENCODING, "deflate")
        .body(Body::empty())?;
    let res = service.serve(request).await?;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CONTENT_ENCODING], "deflate");
    assert!(!res.headers().contains_key(header::CONTENT_LENGTH));
    let compressed = res.into_body().collect().await?.to_bytes();
    let mut decoded = Vec::new();
    flate2::read::ZlibDecoder::new(&compressed[..]).read_to_end(&mut decoded)?;
    assert_eq!(decoded, plain);
    Ok(())
}

#[tokio::test]
async fn empty_deflate_bodies_are_allowed() {
    for tolerate in [false, true] {
        for frames in [vec![], vec![Bytes::new(), Bytes::new()]] {
            let body = response(
                move || {
                    Body::from_stream(stream::iter(
                        frames.clone().into_iter().map(Ok::<_, Infallible>),
                    ))
                },
                tolerate,
            )
            .await;
            assert!(body.collect().await.unwrap().to_bytes().is_empty());
        }
        assert!(
            response(Body::empty, tolerate)
                .await
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn extra_frame_after_raw_stream_still_errors() {
    for data in [
        Bytes::from_static(&[0x4b, 0xce, 0, 0]),
        Bytes::from_static(RAW_COLLISION),
    ] {
        let body = response(
            move || {
                Body::from_stream(stream::iter([
                    Ok::<_, Infallible>(data.clone()),
                    Ok(Bytes::from_static(b"extra")),
                ]))
            },
            true,
        )
        .await;
        let err = body.collect().await.unwrap_err();
        assert!(err.to_string().contains("extra bytes"), "{err}");
    }
}

#[tokio::test]
async fn deflate_streams_output_before_the_next_input_frame() {
    let plain = vec![b'x'; 65536];
    for wrapped in [true, false] {
        let wire = Bytes::from(encode(&plain, wrapped));
        let prefix = wire.slice(..wire.len() / 2);
        let mut body = response(
            move || {
                let input =
                    stream::iter([Ok::<_, Infallible>(prefix.clone())]).chain(stream::pending());
                Body::from_stream(input)
            },
            true,
        )
        .await;

        let frame = body
            .frame()
            .now_or_never()
            .expect("the origin is stalled but a decoded prefix is ready")
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert!(!frame.is_empty() && plain.starts_with(&frame));
    }
}

#[tokio::test]
async fn raw_retry_rejoins_unread_input_in_a_large_frame() {
    // 78 9c is a common zlib header. The raw stored block spans 0x409c bytes.
    let mut wire = vec![0x78, 0x9c, 0x40, !0x9c, !0x40];
    let plain = vec![b'x'; 0x409c];
    wire.extend_from_slice(&plain);
    wire.extend_from_slice(&[3, 0]);
    assert_eq!(decode(wire, false).await.unwrap(), plain);
}

#[tokio::test]
async fn ambiguous_deflate_never_retries_transport_errors() {
    let wire = Bytes::from_static(RAW_COLLISION);
    let mut silent = AMBIGUOUS.to_vec();
    silent.extend([0, 0, 0, 0xff, 0xff].repeat(20));
    for data in [
        wire.slice(..1),
        wire.slice(..2),
        wire.slice(..5),
        wire.slice(..7),
        Bytes::from(silent),
    ] {
        for tolerate in [true, false] {
            let prefix = data.clone();
            let mut body = response(
                move || {
                    Body::from_stream(
                        stream::iter([Ok(prefix.clone()), Err(std::io::Error::other("transport"))])
                            .chain(stream::pending()),
                    )
                },
                tolerate,
            )
            .await;
            let err = body
                .frame()
                .now_or_never()
                .expect("must not poll past an error")
                .unwrap()
                .unwrap_err();
            assert_eq!(err.to_string(), "transport");
        }
    }
}

#[tokio::test]
async fn raw_retry_does_not_wait_for_source_eof() {
    let mut body = response(
        || {
            let wire = Bytes::from_static(&RAW_COLLISION[..7]);
            Body::from_stream(stream::iter([Ok::<_, Infallible>(wire)]).chain(stream::pending()))
        },
        true,
    )
    .await;
    let frame = body.frame().now_or_never().expect("decoded prefix ready");
    assert_eq!(frame.unwrap().unwrap().into_data().unwrap(), "A");
}

// 08 1d starts a zlib stream with an empty dynamic block and an empty
// stored block. As raw DEFLATE, the same bytes start a 0x7c1d-byte stored
// block. This lets us move a zlib error without changing the raw framing.
const AMBIGUOUS: &[u8] = &[
    0x08, 0x1d, 0x7c, 0xe2, 0x83, 0x0d, 0, 0, 0, 0, 0x20, 0xf4, 0xff, 0xd5, 0x9d, 0xd0, 0x16, 0, 0,
    0xff, 0xff,
];

fn finish_as_raw(mut bytes: Vec<u8>) -> Bytes {
    bytes.push(7); // Reserved block type under the zlib interpretation.
    bytes.resize(5 + 0x7c1d, b'x');
    bytes.extend([3, 0]);
    Bytes::from(bytes)
}

#[tokio::test]
async fn replay_is_bounded_even_when_zlib_produces_nothing() {
    for fixed in [3, 4] {
        let mut bytes = AMBIGUOUS.to_vec();
        // Preceding an empty stored block with an empty fixed block adds
        // one byte after alignment. Fail after exactly 999 or 1000 bytes.
        bytes.extend([2, 0, 0, 0, 0xff, 0xff].repeat(fixed));
        bytes.extend([0, 0, 0, 0xff, 0xff].repeat(195 - fixed));
        let offset = bytes.len();
        let wire = finish_as_raw(bytes);
        for size in [1, wire.len()] {
            let input = wire.clone();
            let body = response(
                move || {
                    Body::from_stream(stream::iter(
                        chunks(input.clone(), size).map(Ok::<_, Infallible>),
                    ))
                },
                true,
            )
            .await;
            let result = body.collect().await;
            if offset < 1000 {
                assert_eq!(result.unwrap().to_bytes(), wire.slice(5..wire.len() - 2));
            } else {
                result.unwrap_err();
            }
        }
    }
}

#[tokio::test]
async fn first_zlib_output_commits_even_when_raw_would_succeed() {
    let mut bytes = AMBIGUOUS.to_vec();
    bytes.extend([0, 1, 0, 0xfe, 0xff, b'A']); // zlib stored block
    let split = bytes.len();
    let wire = finish_as_raw(bytes);
    for tolerate in [false, true] {
        let input = wire.clone();
        let mut body = response(
            move || {
                Body::from_stream(stream::iter([
                    Ok::<_, Infallible>(input.slice(..split)),
                    Ok(input.slice(split..)),
                ]))
            },
            tolerate,
        )
        .await;
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "A"
        );
        if tolerate {
            assert!(body.frame().await.is_none());
        } else {
            body.frame().await.unwrap().unwrap_err();
        }
    }
}
