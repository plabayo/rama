//! `Config::keep_zero_content_length` keeps `Content-Length: 0` on a `1xx` or `204`: accepted
//! by a client, sent by a server.

use super::{LIMIT, Pair};
use crate::h3::{
    Error, client,
    connection::Config,
    qpack::{Encoder, EncoderConfig, ErrorScope},
    server,
};
use parking_lot::Mutex;
use rama_core::{
    bytes::BytesMut, extensions::ExtensionsRef as _, futures::future::join, graceful::WeakScope,
    rt::spawn,
};
use rama_http::io::upgrade::handle_upgrade;
use rama_http_types::{
    Body, HeaderMap, Method, Request, Response, StatusCode,
    body::util::BodyExt as _,
    header,
    proto::{
        h1::ext::informational::OnInformational,
        h3::{Code, FrameHeader, FrameType},
    },
};
use rama_net::uri::Uri;
use std::sync::Arc;

fn config(keep_zero_content_length: bool) -> Config {
    Config {
        keep_zero_content_length,
        max_pushes: 1,
        ..Config::default()
    }
}

/// A request, and the length each interim response to it declares.
fn request(method: Method) -> (Request, Arc<Mutex<Vec<Option<String>>>>) {
    let uri = if method == Method::CONNECT {
        Uri::parse_http_request_target("localhost:443", true).unwrap()
    } else {
        Uri::from_static("https://localhost/")
    };
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let interim = Arc::new(Mutex::new(Vec::new()));
    let seen = interim.clone();
    request
        .extensions()
        .insert(OnInformational::new_fn(move |response| {
            seen.lock().push(length(response.headers()));
        }));
    (request, interim)
}

fn length(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::CONTENT_LENGTH)
        .map(|value| value.to_str().unwrap().to_owned())
}

/// What a client makes of a `103` and a `204` with these lengths, then `data`: the length each
/// kept, and whether the body was read. The frames are written by hand, as a server drops them.
async fn receive(
    keep: bool,
    interim_length: &str,
    last_length: &str,
    data: &[u8],
) -> Result<(Vec<Option<String>>, Option<String>, bool), Error> {
    let pair = Pair::in_memory(None, None).await;
    let (mut client, client_driver) =
        client::handshake::<Body, _>(pair.client.clone(), config(keep), WeakScope::detached())
            .unwrap();
    let (_server, server_driver) =
        server::handshake(pair.server.clone(), Config::default()).unwrap();
    spawn(client_driver.run());
    spawn(server_driver.run());
    let (request, interim) = request(Method::GET);
    let serve = async {
        let (mut send, mut recv) = pair.server.accept_bi().await.unwrap();
        recv.read_chunk(usize::MAX, true).await.unwrap().unwrap();
        let mut frames = BytesMut::new();
        for (status, length) in [("103", interim_length), ("204", last_length)] {
            let head = Encoder::before_peer_settings(EncoderConfig::default())
                .encode(
                    u64::from(send.id()),
                    [(":status", status), ("content-length", length)],
                )
                .unwrap();
            FrameHeader::new(FrameType::HEADERS, head.len() as u64)
                .encode(&mut frames)
                .unwrap();
            frames.extend_from_slice(&head);
        }
        if !data.is_empty() {
            FrameHeader::new(FrameType::DATA, data.len() as u64)
                .encode(&mut frames)
                .unwrap();
            frames.extend_from_slice(data);
        }
        send.write_chunk(frames.freeze()).await.unwrap();
        // Fails once the client stopped a stream it refused.
        _ = send.finish();
        (send, recv)
    };
    let (response, _streams) = join(client.send_request(request), serve).await;
    let result = match response {
        Ok(response) => {
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
            let last = length(response.headers());
            let read = response.into_body().collect().await.is_ok();
            Ok((interim.lock().clone(), last, read))
        }
        Err(error) => Err(error),
    };
    pair.close().await;
    result
}

#[tokio::test]
async fn a_client_keeps_only_a_zero_length_when_asked_to() {
    tokio::time::timeout(LIMIT, async {
        let zero = || Some("0".to_owned());
        assert_eq!(
            receive(true, "0", "0", b"").await.unwrap(),
            (vec![zero()], zero(), true)
        );
        // Content past the kept length is refused, as on any `204`.
        assert_eq!(
            receive(true, "0", "0", b"content").await.unwrap(),
            (vec![zero()], zero(), false)
        );
        for (keep, interim, last) in [(true, "0", "5"), (true, "5", "0"), (false, "0", "0")] {
            let error = receive(keep, interim, last, b"").await.unwrap_err();
            assert_eq!(error.code(), Code::H3_MESSAGE_ERROR, "{interim} {last}");
            assert_eq!(error.scope(), ErrorScope::Stream, "{interim} {last}");
        }
    })
    .await
    .unwrap();
}

/// (method, status, declared length, body, length sent when keeping a zero one)
type Case = (
    Method,
    u16,
    Option<&'static str>,
    &'static str,
    Option<&'static str>,
);

const CASES: &[Case] = &[
    (Method::GET, 204, Some("0"), "", Some("0")),
    (Method::HEAD, 204, Some("0"), "", Some("0")),
    (Method::GET, 204, Some("0"), "discarded", Some("0")),
    (Method::GET, 204, Some("9"), "discarded", None),
    (Method::GET, 204, None, "", None),
    // A tunnel follows, whatever the status (RFC 9110 §9.3.6).
    (Method::CONNECT, 200, Some("0"), "", None),
    (Method::CONNECT, 204, Some("0"), "", None),
];

#[tokio::test]
async fn a_server_sends_only_a_zero_length_when_asked_to() {
    tokio::time::timeout(LIMIT, async {
        for keep in [true, false] {
            let pair = Pair::in_memory(None, None).await;
            // The client keeps the field, to show what the server sent.
            let (mut client, client_driver) = client::handshake::<Body, _>(
                pair.client.clone(),
                config(true),
                WeakScope::detached(),
            )
            .unwrap();
            let (mut server, server_driver) =
                server::handshake(pair.server.clone(), config(keep)).unwrap();
            spawn(client_driver.run());
            spawn(server_driver.run());
            for case in CASES {
                let (method, status, declared, body, kept) = case.clone();
                let tunnel = method == Method::CONNECT;
                let (request, interim) = request(method);
                let serve = async {
                    let (request, mut responder) =
                        server.accept().await.unwrap().resolve().await.unwrap();
                    let upgrade = handle_upgrade(request);
                    for length in ["0", "9"] {
                        let interim = Response::builder()
                            .status(103)
                            .header(header::CONTENT_LENGTH, length)
                            .body(())
                            .unwrap();
                        responder.send_informational(interim).await.unwrap();
                    }
                    let mut response = Response::builder().status(status);
                    if let Some(length) = declared {
                        response = response.header(header::CONTENT_LENGTH, length);
                    }
                    let response = response.body(Body::from(body)).unwrap();
                    responder.send_response(response).await.unwrap();
                    if tunnel {
                        // Holds the stream open until the client read the head.
                        Some(upgrade.await.unwrap())
                    } else {
                        None
                    }
                };
                let exchange = async {
                    let response = client.send_request(request).await.unwrap();
                    assert_eq!(response.status().as_u16(), status);
                    let sent = length(response.headers());
                    if !tunnel {
                        let body = response.into_body().collect().await.unwrap();
                        assert!(body.to_bytes().is_empty(), "{case:?}");
                    }
                    sent
                };
                let (sent, _tunnel) = join(exchange, serve).await;
                assert_eq!(sent.as_deref(), kept.filter(|_| keep), "{case:?} {keep}");
                let zero = keep.then(|| "0".to_owned());
                assert_eq!(*interim.lock(), [zero, None], "{case:?} {keep}");
            }
            pair.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_pushed_response_keeps_a_zero_length() {
    tokio::time::timeout(LIMIT, async {
        let pair = Pair::in_memory(None, None).await;
        let (mut client, client_driver) =
            client::handshake::<Body, _>(pair.client.clone(), config(true), WeakScope::detached())
                .unwrap();
        let mut pushes = client.take_pushes().unwrap();
        let (mut server, server_driver) =
            server::handshake(pair.server.clone(), config(true)).unwrap();
        spawn(client_driver.run());
        spawn(server_driver.run());
        let no_content = || {
            Response::builder()
                .status(204)
                .header(header::CONTENT_LENGTH, "0")
                .body(Body::empty())
                .unwrap()
        };
        let serve = async {
            let (_request, mut responder) = server.accept().await.unwrap().resolve().await.unwrap();
            responder.ready_for_push().await.unwrap();
            let promised = Request::builder()
                .uri("https://localhost/pushed")
                .body(())
                .unwrap();
            let pushed = responder.push(promised).await.unwrap();
            pushed.send_response(no_content()).await.unwrap();
            responder.send_response(no_content()).await.unwrap();
        };
        let consume = async {
            let response = pushes.next().await.unwrap().response().await.unwrap();
            assert_eq!(length(response.headers()).as_deref(), Some("0"));
            response.into_body().collect().await.unwrap();
        };
        let (request, _interim) = request(Method::GET);
        let (response, _) = join(client.send_request(request), join(serve, consume)).await;
        response.unwrap();
        pair.close().await;
    })
    .await
    .unwrap();
}
