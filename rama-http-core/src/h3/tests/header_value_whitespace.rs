//! Outer SP and HTAB of regular field values over HTTP/3, for each policy of either side.

use rama_http_types::proto::{
    HeaderValueWhitespacePolicy, ReceivedHeaderValueWhitespace, SentHeaderValueWhitespace,
};

use super::*;

/// A `Content-Security-Policy` as some origins send it: its last directive ends in `; `.
const CSP: &str = "default-src 'self'; script-src 'self'; ";

fn config(policy: HeaderValueWhitespacePolicy) -> Config {
    Config {
        header_value_whitespace: policy,
        ..Config::default()
    }
}

fn value(bytes: &'static str, sensitive: bool) -> HeaderValue {
    let mut value = HeaderValue::from_static(bytes);
    value.set_sensitive(sensitive);
    value
}

/// Fields with outer whitespace as sent, with what each receive policy keeps of them;
/// `None` for the strict policy, which rejects the message.
fn cases() -> [(&'static str, &'static str, bool); 5] {
    [
        ("content-security-policy", CSP, false),
        ("x-repeated", "\t dynamic value \t", false),
        ("x-blank", " \t ", false),
        ("x-secret", " token", true),
        ("x-plain", "a \t b", false),
    ]
}

fn expected(policy: ReceivedHeaderValueWhitespace, raw: &str) -> Vec<u8> {
    match policy {
        ReceivedHeaderValueWhitespace::Preserve => raw.as_bytes().to_vec(),
        _ => raw.trim_matches([' ', '\t']).as_bytes().to_vec(),
    }
}

fn assert_fields(headers: &HeaderMap, policy: ReceivedHeaderValueWhitespace) {
    for (name, raw, sensitive) in cases() {
        let received = &headers[name];
        assert_eq!(
            received.as_bytes(),
            expected(policy, raw),
            "{policy:?} {name}"
        );
        assert_eq!(received.is_sensitive(), sensitive, "{name}");
    }
    let near: Vec<_> = headers
        .get_all("x-near")
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    assert_eq!(near, [&b"v"[..], &expected(policy, "v ")], "{policy:?}");
}

fn with_cases(mut headers: HeaderMap) -> HeaderMap {
    for (name, raw, sensitive) in cases() {
        headers.append(HeaderName::from_static(name), value(raw, sensitive));
    }
    // Values that only differ in outer whitespace stay apart in the QPACK tables.
    headers.append("x-near", HeaderValue::from_static("v"));
    headers.append("x-near", HeaderValue::from_static("v "));
    headers
}

/// Responses with outer whitespace, sent as given, follow the client's receive policy:
/// rejected per stream, leaving the connection usable, or trimmed or kept, dynamic QPACK
/// references and trailers included.
#[tokio::test]
async fn responses_follow_the_client_receive_policy() {
    let receiving = |receive| {
        config(HeaderValueWhitespacePolicy::new(
            receive,
            SentHeaderValueWhitespace::Trim,
        ))
    };
    for (receive, client_config) in [
        (
            ReceivedHeaderValueWhitespace::Reject,
            receiving(ReceivedHeaderValueWhitespace::Reject),
        ),
        (
            ReceivedHeaderValueWhitespace::Trim,
            receiving(ReceivedHeaderValueWhitespace::Trim),
        ),
        (
            ReceivedHeaderValueWhitespace::Preserve,
            receiving(ReceivedHeaderValueWhitespace::Preserve),
        ),
        // A configuration left at its default trims.
        (ReceivedHeaderValueWhitespace::Trim, Config::default()),
    ] {
        timeout(LIMIT, async {
            let pair = Pair::new(None, None).await;
            let (mut client, client_driver) = client::handshake::<Body, _>(
                pair.client.clone(),
                client_config,
                WeakScope::detached(),
            )
            .unwrap();
            let (mut server, server_driver) = server::handshake(
                pair.server.clone(),
                config(HeaderValueWhitespacePolicy::PRESERVE),
            )
            .unwrap();
            let client_driver = spawn(client_driver.run());
            let server_driver = spawn(server_driver.run());
            let serve = spawn(async move {
                while let Ok(accepted) = server.accept().await {
                    let (request, response) = accepted.resolve().await.unwrap();
                    let plain = request.uri().request_target() == "/plain";
                    let mut trailers = HeaderMap::new();
                    let trailer = if plain { "t" } else { " t " };
                    trailers.insert("x-trailer", HeaderValue::from_static(trailer));
                    let body = Body::from_frame_stream(rama_core::futures::stream::iter([
                        Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(b"ok"))),
                        Ok(Frame::trailers(trailers)),
                    ]));
                    let mut reply = Response::new(body);
                    if !plain {
                        *reply.headers_mut() = with_cases(HeaderMap::new());
                    }
                    // A peer that went away from a rejected stream may refuse it.
                    _ = response.send_response(reply).await;
                }
            });
            for _ in 0..3 {
                let request = Request::builder()
                    .uri("https://localhost/csp")
                    .version(Version::HTTP_3)
                    .body(Body::empty())
                    .unwrap();
                let result = client.send_request(request).await;
                if receive == ReceivedHeaderValueWhitespace::Reject {
                    result.unwrap_err();
                } else {
                    let response = result.unwrap();
                    assert_fields(response.headers(), receive);
                    let collected = response.into_body().collect().await.unwrap();
                    assert_eq!(
                        collected.trailers().unwrap()["x-trailer"].as_bytes(),
                        expected(receive, " t ")
                    );
                }
                // Other streams of the connection carry on.
                let request = Request::builder()
                    .uri("https://localhost/plain")
                    .version(Version::HTTP_3)
                    .body(Body::empty())
                    .unwrap();
                let response = client.send_request(request).await.unwrap();
                let collected = response.into_body().collect().await.unwrap();
                assert_eq!(collected.to_bytes(), "ok");
            }
            pair.client.close(0u32, b"test complete");
            _ = client_driver.await.unwrap();
            _ = server_driver.await.unwrap();
            serve.abort();
            pair.close().await;
        })
        .await
        .unwrap();
    }
}

/// Requests follow the client's send policy on the wire and the server's receive policy.
#[tokio::test]
async fn requests_follow_the_client_send_and_server_receive_policies() {
    let receiving = |receive| {
        config(HeaderValueWhitespacePolicy::new(
            receive,
            SentHeaderValueWhitespace::Trim,
        ))
    };
    for (send, receive, server_config) in [
        (
            SentHeaderValueWhitespace::Trim,
            ReceivedHeaderValueWhitespace::Preserve,
            receiving(ReceivedHeaderValueWhitespace::Preserve),
        ),
        (
            SentHeaderValueWhitespace::Preserve,
            ReceivedHeaderValueWhitespace::Preserve,
            receiving(ReceivedHeaderValueWhitespace::Preserve),
        ),
        (
            SentHeaderValueWhitespace::Preserve,
            ReceivedHeaderValueWhitespace::Trim,
            receiving(ReceivedHeaderValueWhitespace::Trim),
        ),
        (
            SentHeaderValueWhitespace::Preserve,
            ReceivedHeaderValueWhitespace::Reject,
            receiving(ReceivedHeaderValueWhitespace::Reject),
        ),
        // A configuration left at its default trims.
        (
            SentHeaderValueWhitespace::Preserve,
            ReceivedHeaderValueWhitespace::Trim,
            Config::default(),
        ),
    ] {
        timeout(LIMIT, async {
            let pair = Pair::new(None, None).await;
            let (mut client, client_driver) = client::handshake::<Body, _>(
                pair.client.clone(),
                config(HeaderValueWhitespacePolicy::new(
                    ReceivedHeaderValueWhitespace::Reject,
                    send,
                )),
                WeakScope::detached(),
            )
            .unwrap();
            let (mut server, server_driver) =
                server::handshake(pair.server.clone(), server_config).unwrap();
            let client_driver = spawn(client_driver.run());
            let server_driver = spawn(server_driver.run());
            // What the server receives once the client sent it: trimmed unless preserved.
            let seen = match send {
                SentHeaderValueWhitespace::Trim => ReceivedHeaderValueWhitespace::Trim,
                SentHeaderValueWhitespace::Preserve => receive,
            };
            let serve = spawn(async move {
                while let Ok(accepted) = server.accept().await {
                    let Ok((request, response)) = accepted.resolve().await else {
                        continue;
                    };
                    if request.uri().request_target() == "/fields" {
                        assert_fields(request.headers(), seen);
                        let collected = request.into_body().collect().await.unwrap();
                        assert_eq!(
                            collected.trailers().unwrap()["x-trailer"].as_bytes(),
                            expected(seen, "\tt\t")
                        );
                    }
                    response
                        .send_response(Response::new(Body::from("ok")))
                        .await
                        .unwrap();
                }
            });
            for _ in 0..3 {
                let mut trailers = HeaderMap::new();
                trailers.insert("x-trailer", HeaderValue::from_static("\tt\t"));
                let body = Body::from_frame_stream(rama_core::futures::stream::iter([
                    Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(b"body"))),
                    Ok(Frame::trailers(trailers)),
                ]));
                let mut request = Request::builder()
                    .method(Method::POST)
                    .uri("https://localhost/fields")
                    .version(Version::HTTP_3)
                    .body(body)
                    .unwrap();
                *request.headers_mut() = with_cases(HeaderMap::new());
                let sent = client.send_request(request).await;
                if receive == ReceivedHeaderValueWhitespace::Reject
                    && send == SentHeaderValueWhitespace::Preserve
                {
                    let response = sent.unwrap();
                    assert_eq!(response.status(), 400);
                } else {
                    let response = sent.unwrap();
                    assert_eq!(response.status(), 200);
                    // The record of the request as sent keeps what went on the wire.
                    let recorded = response.extensions().get_ref::<RequestHeaders>().unwrap();
                    assert_fields(
                        recorded,
                        match send {
                            SentHeaderValueWhitespace::Trim => ReceivedHeaderValueWhitespace::Trim,
                            SentHeaderValueWhitespace::Preserve => {
                                ReceivedHeaderValueWhitespace::Preserve
                            }
                        },
                    );
                }
                let request = Request::builder()
                    .uri("https://localhost/plain")
                    .version(Version::HTTP_3)
                    .body(Body::empty())
                    .unwrap();
                assert_eq!(client.send_request(request).await.unwrap().status(), 200);
            }
            assert!(client.dynamic_insert_count() > 0);
            pair.client.close(0u32, b"test complete");
            _ = client_driver.await.unwrap();
            _ = server_driver.await.unwrap();
            serve.abort();
            pair.close().await;
        })
        .await
        .unwrap();
    }
}
