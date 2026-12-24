//! An HTTP/2 client request the peer provably never processed reports
//! [`Error::is_refused`] (RFC 9113 section 8.7), a processed one never does.
//!
//! [`Error::is_refused`]: rama_http_core::Error::is_refused

#![expect(clippy::unwrap_used, clippy::expect_used, reason = "test fixtures")]

use rama_core::{ServiceInput, bytes::Bytes, extensions::ExtensionsRef, graceful::WeakScope};
use rama_http::{Body, Request};
use rama_http_core::{
    body::Incoming,
    client::conn::http2,
    h2::{Reason, server as h2_server},
};
use rama_http_types::Response;
use std::{future::poll_fn, time::Duration};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream},
    sync::oneshot,
    task::JoinHandle,
    time::{sleep, timeout},
};

type Origin = h2_server::Connection<ServiceInput<DuplexStream>, Bytes>;
type ClientConn = JoinHandle<rama_http_core::Result<()>>;

async fn connect() -> (http2::SendRequest<Body>, Origin, ClientConn) {
    connect_with(h2_server::Builder::new()).await
}

async fn connect_with(
    origin: h2_server::Builder,
) -> (http2::SendRequest<Body>, Origin, ClientConn) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (origin_tx, origin_rx) = oneshot::channel();
    tokio::spawn(async move {
        let origin = origin
            .handshake(ServiceInput::new(server_io))
            .await
            .unwrap();
        assert!(origin_tx.send(origin).is_ok(), "test awaits the origin");
    });
    let (client, conn) = http2::handshake(WeakScope::detached(), ServiceInput::new(client_io))
        .await
        .unwrap();
    let conn = tokio::spawn(conn);
    (client, origin_rx.await.unwrap(), conn)
}

fn send(
    client: &http2::SendRequest<Body>,
    method: &str,
    body: &'static str,
) -> JoinHandle<rama_http_core::Result<Response<Incoming>>> {
    let mut client = client.clone();
    let req = Request::builder()
        .method(method)
        .uri("https://example.test/")
        .body(Body::from(body))
        .unwrap();
    tokio::spawn(async move { client.send_request(req).await })
}

async fn next_stream(
    origin: &mut Origin,
) -> (
    rama_http_types::Request<rama_http_core::h2::RecvStream>,
    h2_server::SendResponse<Bytes>,
) {
    origin.accept().await.unwrap().unwrap()
}

/// Close the origin with a `GOAWAY` naming the last stream it processed.
async fn go_away(mut origin: Origin, reason: Reason) {
    origin.abrupt_shutdown(reason);
    _ = poll_fn(|cx| origin.poll_closed(cx)).await;
}

#[tokio::test]
async fn head_response_preserves_content_length_and_reports_an_empty_body() {
    use rama_http_types::StreamingBody as _;

    let (client, mut origin, _driver) = connect().await;
    let response = send(&client, "HEAD", "");
    let (_, mut reply) = next_stream(&mut origin).await;
    reply
        .send_informational(
            Response::builder()
                .status(103)
                .header("content-length", "0")
                .body(())
                .unwrap(),
        )
        .unwrap();
    reply
        .send_response(
            Response::builder()
                .header("content-length", "123")
                .body(())
                .unwrap(),
            true,
        )
        .unwrap();
    let origin = tokio::spawn(async move { while origin.accept().await.is_some() {} });
    let response = timeout(Duration::from_secs(5), response)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(response.headers()["content-length"], "123");
    assert_eq!(response.body().size_hint().exact(), Some(0));
    origin.abort();
}

fn assert_protocol_error(error: &(dyn std::error::Error + 'static)) {
    let reason = rama_core::error::error_chain(error)
        .find_map(|cause| cause.downcast_ref::<rama_http_core::h2::Error>())
        .and_then(rama_http_core::h2::Error::reason);
    assert_eq!(reason, Some(Reason::PROTOCOL_ERROR), "{error:?}");
}

#[tokio::test]
async fn no_content_strips_zero_and_rejects_positive_lengths() {
    use rama_http::body::util::BodyExt as _;

    for (length, end_stream) in [("0", true), ("13", true), ("13", false)] {
        let (client, mut origin, _driver) = connect().await;
        let response = send(&client, "GET", "");
        let (_, mut reply) = next_stream(&mut origin).await;
        let _stream = reply
            .send_response(
                Response::builder()
                    .status(204)
                    .header("content-length", length)
                    .body(())
                    .unwrap(),
                end_stream,
            )
            .unwrap();
        let origin = tokio::spawn(async move { while origin.accept().await.is_some() {} });
        let result = timeout(Duration::from_secs(5), response)
            .await
            .unwrap()
            .unwrap();
        if length == "0" {
            let response = result.unwrap();
            assert_eq!(response.status(), 204);
            assert!(!response.headers().contains_key("content-length"));
            assert!(
                response
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );
        } else {
            assert_protocol_error(&result.unwrap_err());
        }
        origin.abort();
    }
}

#[tokio::test]
async fn no_content_rejects_data_even_without_content_length() {
    use rama_http::body::util::BodyExt as _;

    let (client, mut origin, _driver) = connect().await;
    let response = send(&client, "GET", "");
    let (_, mut reply) = next_stream(&mut origin).await;
    let mut stream = reply
        .send_response(Response::builder().status(204).body(()).unwrap(), false)
        .unwrap();
    let origin = tokio::spawn(async move { while origin.accept().await.is_some() {} });
    let response = timeout(Duration::from_secs(5), response)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 204);
    stream
        .send_data(Bytes::from_static(b"content"), true)
        .unwrap();
    let error = timeout(Duration::from_secs(5), response.into_body().collect())
        .await
        .unwrap()
        .unwrap_err();
    assert_protocol_error(&error);
    origin.abort();
}

#[tokio::test]
async fn interim_length_never_frames_the_final_response() {
    use rama_http::body::util::BodyExt as _;
    use rama_http_types::proto::h1::ext::informational::OnInformational;

    timeout(Duration::from_secs(5), async {
        let (mut client, mut origin, _driver) = connect().await;
        for (interim, final_length) in [
            (Some("3"), None),
            (Some("invalid"), None),
            (Some("0"), None),
            (None, None),
            (Some("0, 0"), Some("3")),
        ] {
            let req = Request::builder()
                .uri("https://example.test/")
                .body(Body::empty())
                .unwrap();
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            req.extensions()
                .insert(OnInformational::new_fn(move |head| {
                    assert!(!head.headers().contains_key("content-length"));
                    tx.send(head.status()).unwrap();
                }));
            let serve = async {
                let (_, mut reply) = next_stream(&mut origin).await;
                let mut hints = Response::builder().status(103);
                if let Some(value) = interim {
                    hints = hints.header("content-length", value);
                }
                reply.send_informational(hints.body(()).unwrap()).unwrap();
                reply
                    .send_informational(Response::builder().status(102).body(()).unwrap())
                    .unwrap();
                let mut head = Response::builder();
                if let Some(value) = final_length {
                    head = head.header("content-length", value);
                }
                let mut stream = reply.send_response(head.body(()).unwrap(), false).unwrap();
                stream.send_data(Bytes::from_static(b"abc"), true).unwrap();
                std::future::poll_fn(|cx| origin.poll_closed(cx))
                    .await
                    .unwrap();
            };
            let receive = async {
                let result = client.send_request(req).await;
                if matches!(interim, Some("3" | "invalid")) {
                    assert_protocol_error(&result.unwrap_err());
                    rx.try_recv().unwrap_err();
                } else {
                    let response = result.unwrap();
                    assert_eq!(rx.try_recv().unwrap(), 103);
                    assert_eq!(rx.try_recv().unwrap(), 102);
                    assert_eq!(response.status(), 200);
                    assert_eq!(
                        response.into_body().collect().await.unwrap().to_bytes(),
                        "abc"
                    );
                }
            };
            tokio::select! { () = serve => panic!("origin closed"), () = receive => {} }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn final_length_and_data_are_checked_independently_per_stream() {
    use rama_http::body::util::BodyExt as _;
    use rama_http_types::StreamingBody as _;

    timeout(Duration::from_secs(5), async {
        let (client, mut origin, _driver) = connect().await;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let driver = tokio::spawn(async move {
            while let Some(stream) = origin.accept().await {
                tx.send(stream.unwrap().1).unwrap();
            }
        });
        for (status, lengths, valid) in [
            (204, &["0", "0"][..], true),
            (204, &["00, 0"], true),
            (204, &["0", "3"], false),
            (204, &["0, 3"], false),
            (204, &["invalid"], false),
            (304, &["3", "4"], false),
            (304, &["3"], true),
            (204, &[], true),
        ] {
            let response = send(&client, "GET", "");
            let mut reply = rx.recv().await.unwrap();
            let mut head = Response::builder().status(status);
            for &length in lengths {
                head = head.header("content-length", length);
            }
            reply.send_response(head.body(()).unwrap(), true).unwrap();
            let result = response.await.unwrap();
            if valid {
                let response = result.unwrap();
                assert_eq!(
                    response.headers().contains_key("content-length"),
                    status == 304
                );
                assert_eq!(response.body().size_hint().exact(), Some(0));
                assert!(
                    response
                        .into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes()
                        .is_empty()
                );
            } else {
                assert_protocol_error(&result.unwrap_err());
            }
        }

        for (status, length, data, valid) in [
            (304, None, "abc", false),
            (304, Some("3"), "abc", false),
            (304, Some("3"), "", true),
            (204, Some("0"), "abc", false),
            (205, Some("3"), "abc", true),
            (205, Some("0"), "", true),
            (205, Some("3"), "ab", false),
            (200, Some("3"), "ab", false),
            (200, Some("3"), "abcd", false),
            (200, Some("3"), "abc", true),
        ] {
            let response = send(&client, "GET", "");
            let mut reply = rx.recv().await.unwrap();
            let mut head = Response::builder().status(status);
            if let Some(length) = length {
                head = head.header("content-length", length);
            }
            let mut stream = reply.send_response(head.body(()).unwrap(), false).unwrap();
            let response = response.await.unwrap().unwrap();
            if status == 304 {
                assert_eq!(response.body().size_hint().exact(), Some(0));
                if let Some(length) = length {
                    assert_eq!(response.headers()["content-length"], length);
                }
            }
            stream
                .send_data(Bytes::from_static(data.as_bytes()), true)
                .unwrap();
            let body = response.into_body().collect().await;
            if valid {
                assert_eq!(body.unwrap().to_bytes(), data);
            } else {
                assert_protocol_error(&body.unwrap_err());
            }
        }
        driver.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pushed_head_and_not_modified_preserve_representation_lengths() {
    timeout(Duration::from_secs(5), async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (client, origin) = tokio::join!(
            rama_http_core::h2::client::Builder::new()
                .with_enable_push(true)
                .handshake::<_, Bytes>(ServiceInput::new(client_io)),
            h2_server::handshake(ServiceInput::new(server_io))
        );
        let (mut client, driver) = client.unwrap();
        let driver = tokio::spawn(driver);
        let mut origin = origin.unwrap();
        let request = |method, uri: &'static str| {
            Request::builder().method(method).uri(uri).body(()).unwrap()
        };
        let (mut response, _) = client
            .send_request(request("GET", "https://example.test/"), true)
            .unwrap();
        let mut pushes = response.push_promises();
        let (_, mut reply) = next_stream(&mut origin).await;
        for (method, path, status) in [
            ("HEAD", "https://example.test/head", 200),
            ("GET", "https://example.test/cached", 304),
        ] {
            let mut push = reply.push_request(request(method, path)).unwrap();
            push.send_response(
                Response::builder()
                    .status(status)
                    .header("content-length", "5")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        }
        reply.send_response(Response::new(()), true).unwrap();
        let server = tokio::spawn(async move { while origin.accept().await.is_some() {} });
        for status in [200, 304] {
            let (_, pushed) = pushes.push_promise().await.unwrap().unwrap().into_parts();
            let response = pushed.await.unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()["content-length"], "5");
            assert!(response.into_body().data().await.is_none());
        }
        response.await.unwrap();
        server.abort();
        driver.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn interim_keeps_connect_tunnels_and_failed_response_framing_distinct() {
    use rama_http::body::util::BodyExt as _;
    use rama_http::io::upgrade::handle_upgrade;

    timeout(Duration::from_secs(5), async {
        for status in [204, 205, 304, 403] {
            let (mut client, mut origin, _driver) = connect().await;
            let response = tokio::spawn(async move {
                client
                    .send_request(
                        Request::builder()
                            .method("CONNECT")
                            .uri("https://example.test:443")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
            });
            let (_, mut reply) = next_stream(&mut origin).await;
            reply
                .send_informational(
                    Response::builder()
                        .status(103)
                        .header("content-length", "0")
                        .body(())
                        .unwrap(),
                )
                .unwrap();
            let length = if status < 300 { "0" } else { "3" };
            let mut stream = reply
                .send_response(
                    Response::builder()
                        .status(status)
                        .header("content-length", length)
                        .body(())
                        .unwrap(),
                    false,
                )
                .unwrap();
            let server = tokio::spawn(async move { while origin.accept().await.is_some() {} });
            let response = response.await.unwrap();
            let data = if status == 304 { "" } else { "abc" };
            stream
                .send_data(Bytes::from_static(data.as_bytes()), true)
                .unwrap();
            if status < 300 {
                let mut tunnel = handle_upgrade(response).await.unwrap();
                let mut buf = [0; 3];
                tunnel.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"abc");
            } else {
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    data
                );
            }
            server.abort();
        }
    })
    .await
    .unwrap();
}

async fn assert_refused(
    resp: JoinHandle<rama_http_core::Result<Response<Incoming>>>,
    refused: bool,
    what: &str,
) {
    let err = timeout(Duration::from_secs(1), resp)
        .await
        .unwrap()
        .unwrap()
        .expect_err("origin went away before responding");
    assert_eq!(err.is_refused(), refused, "{what}: {err:?}");
}

/// The origin goes away while the client already sent more streams after
/// the last one it processed. Only that stream id says what was processed,
/// whatever the `GOAWAY` error code.
#[tokio::test(start_paused = true)]
async fn streams_above_goaway_last_stream_id_are_refused() {
    for reason in [
        Reason::NO_ERROR,
        Reason::ENHANCE_YOUR_CALM,
        Reason::INTERNAL_ERROR,
    ] {
        let (client, mut origin, _conn) = connect().await;

        let processed = send(&client, "GET", "");
        let (_req, _respond) = next_stream(&mut origin).await;

        let unprocessed_get = send(&client, "GET", "");
        let unprocessed_post = send(&client, "POST", "a=1");
        // paused clock: elapses once the client wrote both, unread by the origin
        sleep(Duration::from_millis(10)).await;

        go_away(origin, reason).await;

        assert_refused(
            unprocessed_get,
            true,
            &format!("unprocessed GET, {reason:?}"),
        )
        .await;
        assert_refused(
            unprocessed_post,
            true,
            &format!("unprocessed POST, {reason:?}"),
        )
        .await;
        assert_refused(processed, false, &format!("processed, {reason:?}")).await;
    }
}

/// A stream waiting for a concurrency slot was opened but never sent, so
/// the `GOAWAY` cannot cover it: it is refused, not failed along with the
/// connection.
#[tokio::test(start_paused = true)]
async fn pending_open_stream_above_goaway_is_refused() {
    let (client, mut origin, _conn) =
        connect_with(h2_server::Builder::new().with_max_concurrent_streams(1)).await;

    let processed = send(&client, "GET", "");
    let (_req, _respond) = next_stream(&mut origin).await;
    // paused clock: the client applied the origin's stream limit by now
    sleep(Duration::from_millis(10)).await;

    let pending = send(&client, "POST", "a=1");
    sleep(Duration::from_millis(10)).await;

    go_away(origin, Reason::NO_ERROR).await;

    assert_refused(pending, true, "pending open").await;
    assert_refused(processed, false, "processed").await;
}

/// Only a `REFUSED_STREAM` reset says the stream was not processed.
#[tokio::test(start_paused = true)]
async fn only_refused_stream_reset_is_refused() {
    let (client, mut origin, _conn) = connect().await;

    for (reason, refused) in [
        (Reason::REFUSED_STREAM, true),
        (Reason::CANCEL, false),
        (Reason::INTERNAL_ERROR, false),
    ] {
        let resp = send(&client, "POST", "a=1");
        let (_req, mut respond) = next_stream(&mut origin).await;
        respond.send_reset(reason);
        let (resp, ()) = tokio::join!(resp, async {
            tokio::select! {
                accepted = origin.accept() => panic!("unexpected stream: {accepted:?}"),
                () = sleep(Duration::from_millis(50)) => (),
            }
        });
        let err = resp.unwrap().expect_err("stream was reset");
        assert_eq!(err.is_refused(), refused, "{reason:?}: {err:?}");
    }
}

/// The connection's error carries no request's stream id: even after a
/// `GOAWAY` that did cover the in-flight POST, it must never read as a
/// refusal a retry policy could act on.
#[tokio::test(start_paused = true)]
async fn connection_error_is_never_refused() {
    let (client, mut origin, conn) = connect().await;

    let processed = send(&client, "POST", "a=1");
    let (_req, _respond) = next_stream(&mut origin).await;
    go_away(origin, Reason::INTERNAL_ERROR).await;

    assert_refused(processed, false, "processed").await;
    let err = timeout(Duration::from_secs(1), conn)
        .await
        .unwrap()
        .unwrap()
        .expect_err("origin went away with an error");
    assert!(!err.is_refused(), "connection error: {err:?}");
}

/// Frame header of an empty frame on stream 0.
fn empty_frame(kind: u8) -> [u8; 9] {
    [0, 0, 0, kind, 0, 0, 0, 0, 0]
}

async fn read_request_headers(origin: &mut DuplexStream) -> [u8; 4] {
    const HEADERS: u8 = 0x1;
    loop {
        let mut head = [0; 9];
        origin.read_exact(&mut head).await.unwrap();
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]);
        let mut payload = vec![0; usize::try_from(len).unwrap()];
        origin.read_exact(&mut payload).await.unwrap();
        if head[3] == HEADERS {
            return head[5..].try_into().unwrap();
        }
    }
}

#[tokio::test]
async fn invalid_interim_heads_only_reset_their_stream() {
    timeout(Duration::from_secs(5), async {
        let (client_io, mut origin) = tokio::io::duplex(64 * 1024);
        let (client, conn) = http2::handshake(WeakScope::detached(), ServiceInput::new(client_io))
            .await
            .unwrap();
        tokio::spawn(conn);
        origin.read_exact(&mut [0; 24]).await.unwrap();
        origin.write_all(&empty_frame(4)).await.unwrap();
        // Raw HEADERS with a literal :status. The responder refuses to generate
        // a 101 or to end the stream on a 103. Follow both with a valid 200.
        for (status, flags) in [(b"101", 4), (b"103", 5), (b"200", 5)] {
            let response = send(&client, "GET", "");
            let id = read_request_headers(&mut origin).await;
            let mut frame = vec![0, 0, 5, 1, flags];
            frame.extend_from_slice(&id);
            frame.extend_from_slice(&[0x08, 3]);
            frame.extend_from_slice(status);
            origin.write_all(&frame).await.unwrap();
            let result = response.await.unwrap();
            if status == b"200" {
                assert_eq!(result.unwrap().status(), 200);
            } else {
                assert_protocol_error(&result.unwrap_err());
            }
        }
    })
    .await
    .unwrap();
}

/// The origin has the POST, then sends a frame the client must reject: the
/// client's own `GOAWAY` says nothing about what the origin processed.
#[tokio::test]
async fn locally_detected_connection_error_is_never_refused() {
    const DATA: u8 = 0x0;
    const SETTINGS: u8 = 0x4;

    let (client_io, mut origin) = tokio::io::duplex(64 * 1024);
    let (client, conn) = http2::handshake(WeakScope::detached(), ServiceInput::new(client_io))
        .await
        .unwrap();
    tokio::spawn(conn);
    let processed = send(&client, "POST", "a=1");

    let mut preface = [0; 24];
    origin.read_exact(&mut preface).await.unwrap();
    origin.write_all(&empty_frame(SETTINGS)).await.unwrap();
    read_request_headers(&mut origin).await;
    // DATA on stream 0 is a connection error (RFC 9113 section 6.1)
    origin.write_all(&empty_frame(DATA)).await.unwrap();

    let err = timeout(Duration::from_secs(1), processed)
        .await
        .unwrap()
        .unwrap()
        .expect_err("client rejected the connection");
    let cause = std::error::Error::source(&err)
        .and_then(|cause| cause.downcast_ref::<rama_http_core::h2::Error>())
        .expect("h2 cause");
    assert!(cause.is_go_away() && cause.is_library(), "got: {err:?}");
    assert!(!err.is_refused(), "processed: {err:?}");
}

/// An abrupt shutdown closes the connection before streams already read but
/// not yet accepted are handed out.
#[tokio::test]
async fn abrupt_shutdown_hands_out_no_queued_stream() {
    let (client, mut origin, _conn) = connect().await;
    let _first = send(&client, "GET", "");
    let _second = send(&client, "GET", "");
    // Both heads reach the origin's transport before it reads.
    sleep(Duration::from_millis(50)).await;
    let _accepted = next_stream(&mut origin).await;
    origin.abrupt_shutdown(Reason::NO_ERROR);
    let next = timeout(Duration::from_secs(5), origin.accept())
        .await
        .unwrap();
    assert!(next.is_none(), "queued stream handed out: {next:?}");
}
