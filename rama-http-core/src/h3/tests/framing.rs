//! Response framing fields on HTTP/3 follow the rule HTTP/1.1 and HTTP/2 share.

use rama_core::{
    bytes::{Bytes, BytesMut},
    futures::stream,
    graceful::WeakScope,
    rt::spawn,
};
use rama_http::io::upgrade::handle_upgrade;
use rama_http_types::{
    Body, Method, Request, Response, StatusCode,
    body::{Frame, SizeHint, StreamingBody, util::BodyExt},
    header,
    proto::h3::{Code, FrameHeader, FrameType},
};
use rama_net::uri::Uri;
use std::{
    convert::Infallible,
    pin::Pin,
    task::{Context, Poll},
};

use super::{LIMIT, Pair};
use crate::h3::{
    client,
    connection::Config,
    qpack::{Encoder, EncoderConfig, ErrorScope},
    server,
};

#[derive(Debug, Clone, Copy)]
enum Payload {
    Empty,
    Known(&'static [u8]),
    Streamed(&'static [u8]),
}

/// (method, status, fields, payload, expected `Content-Length` on the wire)
type Case = (
    &'static str,
    u16,
    &'static [(&'static str, &'static str)],
    Payload,
    Option<&'static str>,
);

const CASES: &[Case] = &[
    ("HEAD", 200, &[], Payload::Empty, None),
    ("HEAD", 200, &[], Payload::Known(b"hello world"), Some("11")),
    (
        "HEAD",
        200,
        &[("content-length", "1234")],
        Payload::Empty,
        Some("1234"),
    ),
    ("GET", 200, &[], Payload::Known(b"hello"), Some("5")),
    ("GET", 200, &[], Payload::Empty, None),
    ("GET", 200, &[], Payload::Streamed(b"hello"), None),
    // A known body frames itself: a declared length it does not have is rewritten.
    (
        "GET",
        200,
        &[("content-length", "10")],
        Payload::Known(b"hello"),
        Some("5"),
    ),
    (
        "GET",
        200,
        &[("content-length", "10")],
        Payload::Empty,
        Some("0"),
    ),
    (
        "GET",
        204,
        &[("content-length", "10")],
        Payload::Empty,
        None,
    ),
    (
        "GET",
        304,
        &[("content-length", "1234")],
        Payload::Empty,
        Some("1234"),
    ),
    ("GET", 304, &[], Payload::Empty, None),
    ("GET", 205, &[], Payload::Known(b"discard"), None),
    (
        "GET",
        205,
        &[("content-length", "7")],
        Payload::Streamed(b"discard"),
        Some("0"),
    ),
    ("CONNECT", 205, &[], Payload::Empty, None),
    ("GET", 204, &[], Payload::Known(b"discard"), None),
    (
        "GET",
        304,
        &[("content-length", "1234")],
        Payload::Known(b"discard"),
        Some("1234"),
    ),
    (
        "CONNECT",
        200,
        &[("transfer-encoding", "chunked")],
        Payload::Empty,
        None,
    ),
    (
        "CONNECT",
        200,
        &[("content-length", "0")],
        Payload::Empty,
        None,
    ),
    (
        "CONNECT",
        200,
        &[("content-length", "5")],
        Payload::Known(b"bytes"),
        None,
    ),
    (
        "CONNECT",
        304,
        &[("content-length", "7")],
        Payload::Known(b"discard"),
        Some("7"),
    ),
    ("CONNECT", 407, &[], Payload::Known(b"denied"), Some("6")),
];

fn response(case: &Case) -> Response {
    let (_, status, fields, payload, _) = *case;
    let body = match payload {
        Payload::Empty => Body::empty(),
        Payload::Known(bytes) => Body::from(Bytes::from_static(bytes)),
        Payload::Streamed(bytes) => {
            Body::from_stream(stream::iter([Ok::<_, std::convert::Infallible>(
                Bytes::from_static(bytes),
            )]))
        }
    };
    let mut builder = Response::builder().status(status);
    for (name, value) in fields {
        builder = builder.header(*name, *value);
    }
    builder.body(body).unwrap()
}

fn request(index: usize, case: &Case) -> Request {
    let method = Method::from_bytes(case.0.as_bytes()).unwrap();
    let target = if method == Method::CONNECT {
        Uri::parse_http_request_target(format!("localhost:{index}"), true).unwrap()
    } else {
        Uri::parse_http_request_target(format!("https://localhost/?case={index}"), false).unwrap()
    };
    Request::builder()
        .method(method)
        .uri(target)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn http3_response_framing_follows_the_shared_rule() {
    tokio::time::timeout(LIMIT, async {
        let pair = Pair::new(None, None).await;
        let (mut client, client_driver) = client::handshake::<Body, _>(
            pair.client.clone(),
            Config::default(),
            WeakScope::detached(),
        )
        .unwrap();
        let (mut server, server_driver) =
            server::handshake(pair.server.clone(), Config::default()).unwrap();
        let client_driver = spawn(client_driver.run());
        let server_driver = spawn(server_driver.run());
        let serve = spawn(async move {
            let mut tunnels = Vec::new();
            for case in CASES {
                let (request, response_stream) =
                    server.accept().await.unwrap().resolve().await.unwrap();
                // Holding the upgrade keeps the tunnel's stream open until the client read the head.
                let upgrade = handle_upgrade(request);
                response_stream.send_response(response(case)).await.unwrap();
                if case.0 == "CONNECT" && (200..300).contains(&case.1) {
                    tunnels.push(upgrade.await.unwrap());
                }
            }
            tunnels
        });
        for (index, case) in CASES.iter().enumerate() {
            let response = client.send_request(request(index, case)).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::from_u16(case.1).unwrap(),
                "{case:?}"
            );
            let length = response
                .headers()
                .get("content-length")
                .map(|value| value.to_str().unwrap().to_owned());
            assert_eq!(length.as_deref(), case.4, "{case:?}");
            if case.0 != "CONNECT" || !(200..300).contains(&case.1) {
                let bytes = response.into_body().collect().await.unwrap().to_bytes();
                if case.0 == "HEAD" || matches!(case.1, 204 | 205 | 304) {
                    assert!(bytes.is_empty(), "{case:?}: bodyless response sent DATA");
                }
            }
        }
        drop(serve.await.unwrap());
        pair.client.close(0u32, b"test complete");
        _ = client_driver.await.unwrap();
        _ = server_driver.await.unwrap();
        pair.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http3_strict_connect_framing_rejects_framing_headers() {
    for (name, value) in [("content-length", "0"), ("transfer-encoding", "chunked")] {
        tokio::time::timeout(LIMIT, async {
            let pair = Pair::new(None, None).await;
            let (mut client, client_driver) = client::handshake::<Body, _>(
                pair.client.clone(),
                Config::default(),
                WeakScope::detached(),
            )
            .unwrap();
            let config = Config {
                strict_connect_framing: true,
                ..Config::default()
            };
            let (mut server, server_driver) =
                server::handshake(pair.server.clone(), config).unwrap();
            let client_driver = spawn(client_driver.run());
            let server_driver = spawn(server_driver.run());
            let serve = spawn(async move {
                let (_request, response_stream) =
                    server.accept().await.unwrap().resolve().await.unwrap();
                let response = Response::builder()
                    .header(name, value)
                    .body(Body::empty())
                    .unwrap();
                response_stream.send_response(response).await.unwrap_err()
            });
            let request = Request::builder()
                .method(Method::CONNECT)
                .uri(Uri::parse_http_request_target("localhost:443", true).unwrap())
                .body(Body::empty())
                .unwrap();
            client.send_request(request).await.unwrap_err();
            let error = serve.await.unwrap();
            assert!(
                error.to_string().contains("CONNECT"),
                "strict mode names the refused framing: {error}"
            );
            pair.client.close(0u32, b"test complete");
            _ = client_driver.await.unwrap();
            _ = server_driver.await.unwrap();
            pair.close().await;
        })
        .await
        .unwrap();
    }
}

struct IncorrectLength {
    remaining: Option<Bytes>,
    length: u64,
}

impl StreamingBody for IncorrectLength {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.remaining.take().map(|bytes| Ok(Frame::data(bytes))))
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.length)
    }
}

#[tokio::test]
async fn http3_rejects_bodies_that_disagree_with_their_advertised_length() {
    for length in [2, 8] {
        tokio::time::timeout(LIMIT, async {
            let pair = Pair::new(None, None).await;
            let (mut client, client_driver) = client::handshake::<Body, _>(
                pair.client.clone(),
                Config::default(),
                WeakScope::detached(),
            )
            .unwrap();
            let (mut server, server_driver) =
                server::handshake(pair.server.clone(), Config::default()).unwrap();
            let client_driver = spawn(client_driver.run());
            let server_driver = spawn(server_driver.run());
            let serve = spawn(async move {
                let (_, response_stream) = server.accept().await.unwrap().resolve().await.unwrap();
                response_stream
                    .send_response(Response::new(IncorrectLength {
                        remaining: Some(Bytes::from_static(b"hello")),
                        length,
                    }))
                    .await
                    .unwrap_err()
            });
            let request = Request::builder()
                .uri("https://localhost/")
                .body(Body::empty())
                .unwrap();
            if let Ok(response) = client.send_request(request).await {
                response.into_body().collect().await.unwrap_err();
            }
            let error = serve.await.unwrap();
            assert!(error.to_string().contains("content-length"), "{error}");
            pair.client.close(0u32, b"test complete");
            _ = client_driver.await.unwrap();
            _ = server_driver.await.unwrap();
            pair.close().await;
        })
        .await
        .unwrap();
    }
}

/// A request body of known length frames itself: a declared length it does not have is
/// rewritten before the head is sent.
#[tokio::test]
async fn http3_request_content_length_follows_a_known_body() {
    tokio::time::timeout(LIMIT, async {
        let pair = Pair::new(None, None).await;
        let (mut client, client_driver) = client::handshake::<Body, _>(
            pair.client.clone(),
            Config::default(),
            WeakScope::detached(),
        )
        .unwrap();
        let (mut server, server_driver) =
            server::handshake(pair.server.clone(), Config::default()).unwrap();
        let client_driver = spawn(client_driver.run());
        let server_driver = spawn(server_driver.run());
        let serve = spawn(async move {
            let (request, response_stream) =
                server.accept().await.unwrap().resolve().await.unwrap();
            let length = request.headers()["content-length"].clone();
            let body = request.into_body().collect().await.unwrap().to_bytes();
            response_stream
                .send_response(Response::new(Body::empty()))
                .await
                .unwrap();
            (length, body)
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri("https://localhost/")
            .header("content-length", "10")
            .body(Body::from(Bytes::from_static(b"hey")))
            .unwrap();
        let response = client.send_request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let (length, body) = serve.await.unwrap();
        assert_eq!(length, "3");
        assert_eq!(body.as_ref(), b"hey");
        pair.client.close(0u32, b"test complete");
        _ = client_driver.await.unwrap();
        _ = server_driver.await.unwrap();
        pair.close().await;
    })
    .await
    .unwrap();
}

/// Origins send `Content-Length: 0` on a `204`, which RFC 9110 §8.6 forbids. The frames are
/// written by hand, as a server drops the field.
#[tokio::test]
async fn raw_response_lengths_and_data_are_independent() {
    tokio::time::timeout(LIMIT, async {
        let pair = Pair::in_memory(None, None).await;
        let (mut client, client_driver) = client::handshake::<Body, _>(
            pair.client.clone(),
            Config::default(),
            WeakScope::detached(),
        )
        .unwrap();
        let (_server, server_driver) =
            server::handshake(pair.server.clone(), Config::default()).unwrap();
        spawn(client_driver.run());
        spawn(server_driver.run());
        for (status, length, data, head_ok, body_ok) in [
            ("204", Some("0"), "", true, true),
            ("204", Some("0"), "content", true, false),
            ("204", None, "content", true, false),
            ("204", Some("13"), "", false, false),
            ("204", Some("7"), "content", false, false),
            ("103", Some("0"), "", false, false),
            ("101", None, "", false, false),
            ("304", Some("3"), "", true, true),
            ("304", Some("3"), "abc", true, false),
            ("304", None, "abc", true, false),
            ("205", Some("0"), "", true, true),
            ("205", Some("3"), "abc", true, true),
            ("205", Some("3"), "ab", true, false),
            ("200", Some("3"), "abcd", true, false),
            ("200", Some("3"), "abc", true, true),
        ] {
            let request = Request::builder()
                .uri(Uri::from_static("https://localhost/"))
                .body(Body::empty())
                .unwrap();
            let serve = async {
                let (mut send, mut recv) = pair.server.accept_bi().await.unwrap();
                recv.read_chunk(usize::MAX, true).await.unwrap().unwrap();
                let mut fields = vec![(":status", status)];
                fields.extend(length.map(|length| ("content-length", length)));
                let head = Encoder::before_peer_settings(EncoderConfig::default())
                    .encode(u64::from(send.id()), fields)
                    .unwrap();
                let mut frames = BytesMut::new();
                FrameHeader::new(FrameType::HEADERS, head.len() as u64)
                    .encode(&mut frames)
                    .unwrap();
                frames.extend_from_slice(&head);
                if !data.is_empty() {
                    FrameHeader::new(FrameType::DATA, data.len() as u64)
                        .encode(&mut frames)
                        .unwrap();
                    frames.extend_from_slice(data.as_bytes());
                }
                send.write_chunk(frames.freeze()).await.unwrap();
                // Fails once the client stopped a stream it refused.
                _ = send.finish();
                (send, recv)
            };
            let (result, _streams) = tokio::join!(client.send_request(request), serve);
            if !head_ok {
                let error = result.unwrap_err();
                assert_eq!(error.code(), Code::H3_MESSAGE_ERROR, "{length:?} {data:?}");
                assert_eq!(error.scope(), ErrorScope::Stream, "{length:?} {data:?}");
                continue;
            }
            let response = result.unwrap();
            assert_eq!(response.status().as_str(), status);
            let visible = response
                .headers()
                .get(header::CONTENT_LENGTH)
                .map(|v| v.to_str().unwrap());
            assert_eq!(visible, length.filter(|_| status != "204"));
            let body = response.into_body().collect().await;
            if body_ok {
                assert_eq!(body.unwrap().to_bytes(), data);
            } else {
                assert!(body.is_err(), "{status} {length:?} {data:?}");
            }
        }
        pair.close().await;
    })
    .await
    .unwrap();
}
