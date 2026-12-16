//! Outer SP and HTAB of regular field values over HTTP/2, for each policy of either side.

#![expect(clippy::unwrap_used, reason = "test fixtures")]

use std::{convert::Infallible, time::Duration};

use rama_core::{
    ServiceInput, bytes::Bytes, extensions::ExtensionsRef as _, graceful::WeakScope,
    service::service_fn,
};
use rama_http::{
    Body, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version,
    body::{Frame, util::BodyExt as _},
    conn::H2ServerContextParams,
    proto::{
        HeaderValueWhitespacePolicy, ReceivedHeaderValueWhitespace, RequestHeaders,
        SentHeaderValueWhitespace,
    },
};
use rama_http_core::{
    client::conn::http2,
    h2::{client as h2_client, server as h2_server},
    server,
    service::RamaHttpService,
};
use tokio::{io::duplex, time::timeout};

const LIMIT: Duration = Duration::from_secs(10);

/// A `Content-Security-Policy` as some origins send it: its last directive ends in `; `.
const CSP: &str = "default-src 'self'; script-src 'self'; ";

/// Fields with outer whitespace, as sent, and whether each is sensitive.
const CASES: [(&str, &str, bool); 5] = [
    ("content-security-policy", CSP, false),
    ("x-repeated", "\t dynamic value \t", false),
    ("x-blank", " \t ", false),
    ("x-secret", " token", true),
    ("x-plain", "a \t b", false),
];

fn with_cases(mut headers: HeaderMap) -> HeaderMap {
    for (name, raw, sensitive) in CASES {
        let mut value = HeaderValue::from_static(raw);
        value.set_sensitive(sensitive);
        headers.append(HeaderName::from_static(name), value);
    }
    headers
}

fn expected(policy: ReceivedHeaderValueWhitespace, raw: &str) -> Vec<u8> {
    match policy {
        ReceivedHeaderValueWhitespace::Preserve => raw.as_bytes().to_vec(),
        _ => raw.trim_matches([' ', '\t']).as_bytes().to_vec(),
    }
}

fn assert_fields(headers: &HeaderMap, policy: ReceivedHeaderValueWhitespace) {
    for (name, raw, sensitive) in CASES {
        let received = &headers[name];
        assert_eq!(
            received.as_bytes(),
            expected(policy, raw),
            "{policy:?} {name}"
        );
        assert_eq!(received.is_sensitive(), sensitive, "{name}");
    }
}

fn body_with_trailer(value: &'static str) -> Body {
    let mut trailers = HeaderMap::new();
    trailers.insert("x-trailer", HeaderValue::from_static(value));
    Body::from_frame_stream(rama_core::futures::stream::iter([
        Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"ok"))),
        Ok(Frame::trailers(trailers)),
    ]))
}

/// A server answering `/plain` plainly and any other path with every case and a trailer;
/// requests to `/fields` must carry the cases as `seen`.
fn serve(
    builder: &server::conn::http2::Builder,
    io: ServiceInput<tokio::io::DuplexStream>,
    seen: ReceivedHeaderValueWhitespace,
) {
    tokio::spawn(builder.serve_connection(
        io,
        RamaHttpService::new(service_fn(move |request: Request| async move {
            let path = request.uri().request_target().to_string();
            if path == "/fields" {
                assert_fields(request.headers(), seen);
                let collected = request.into_body().collect().await.unwrap();
                assert_eq!(
                    collected.trailers().unwrap()["x-trailer"].as_bytes(),
                    expected(seen, "\tt\t")
                );
            }
            let plain = path == "/plain";
            let mut response = Response::new(body_with_trailer(if plain { "t" } else { " t " }));
            if path == "/csp" {
                *response.headers_mut() = with_cases(HeaderMap::new());
            }
            Ok::<_, Infallible>(response)
        })),
    ));
}

async fn client(
    policy: HeaderValueWhitespacePolicy,
    io: ServiceInput<tokio::io::DuplexStream>,
) -> http2::SendRequest<Body> {
    let (sender, connection) = http2::Builder::new(WeakScope::detached())
        .with_header_value_whitespace(policy)
        .handshake(io)
        .await
        .unwrap();
    tokio::spawn(connection);
    sender
}

fn get(path: &str) -> Request {
    Request::builder()
        .uri(format!("https://example.test{path}"))
        .version(Version::HTTP_2)
        .body(Body::empty())
        .unwrap()
}

async fn plain_still_served(sender: &mut http2::SendRequest<Body>) {
    let response = sender.send_request(get("/plain")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "ok"
    );
}

/// Responses with outer whitespace, sent as given, follow the client's receive policy:
/// rejected per stream, leaving the connection usable, or trimmed or kept, repeated
/// HPACK entries and trailers included.
#[tokio::test]
async fn responses_follow_the_client_receive_policy() {
    for receive in [
        ReceivedHeaderValueWhitespace::Reject,
        ReceivedHeaderValueWhitespace::Trim,
        ReceivedHeaderValueWhitespace::Preserve,
    ] {
        timeout(LIMIT, async {
            let (client_io, server_io) = duplex(64 * 1024);
            serve(
                &server::conn::http2::Builder::new(WeakScope::detached())
                    .with_header_value_whitespace(HeaderValueWhitespacePolicy::PRESERVE),
                ServiceInput::new(server_io),
                ReceivedHeaderValueWhitespace::Preserve,
            );
            let mut sender = client(
                HeaderValueWhitespacePolicy::new(receive, SentHeaderValueWhitespace::Trim),
                ServiceInput::new(client_io),
            )
            .await;
            for _ in 0..3 {
                let result = sender.send_request(get("/csp")).await;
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
                plain_still_served(&mut sender).await;
            }
        })
        .await
        .unwrap();
    }
}

/// Requests follow the client's send policy on the wire and the server's receive policy;
/// a strict server answers a request it rejects with 400.
#[tokio::test]
async fn requests_follow_the_client_send_and_server_receive_policies() {
    for (send, receive) in [
        (
            SentHeaderValueWhitespace::Trim,
            ReceivedHeaderValueWhitespace::Preserve,
        ),
        (
            SentHeaderValueWhitespace::Preserve,
            ReceivedHeaderValueWhitespace::Preserve,
        ),
        (
            SentHeaderValueWhitespace::Preserve,
            ReceivedHeaderValueWhitespace::Trim,
        ),
        (
            SentHeaderValueWhitespace::Preserve,
            ReceivedHeaderValueWhitespace::Reject,
        ),
    ] {
        timeout(LIMIT, async {
            let (client_io, server_io) = duplex(64 * 1024);
            let seen = match send {
                SentHeaderValueWhitespace::Trim => ReceivedHeaderValueWhitespace::Trim,
                SentHeaderValueWhitespace::Preserve => receive,
            };
            serve(
                &server::conn::http2::Builder::new(WeakScope::detached())
                    .with_header_value_whitespace(HeaderValueWhitespacePolicy::new(
                        receive,
                        SentHeaderValueWhitespace::Trim,
                    )),
                ServiceInput::new(server_io),
                seen,
            );
            let mut sender = client(
                HeaderValueWhitespacePolicy::new(ReceivedHeaderValueWhitespace::Reject, send),
                ServiceInput::new(client_io),
            )
            .await;
            for _ in 0..3 {
                let mut request = Request::builder()
                    .method(Method::POST)
                    .uri("https://example.test/fields")
                    .version(Version::HTTP_2)
                    .body(body_with_trailer("\tt\t"))
                    .unwrap();
                *request.headers_mut() = with_cases(HeaderMap::new());
                let response = sender.send_request(request).await.unwrap();
                if receive == ReceivedHeaderValueWhitespace::Reject
                    && send == SentHeaderValueWhitespace::Preserve
                {
                    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                } else {
                    assert_eq!(response.status(), StatusCode::OK);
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
                plain_still_served(&mut sender).await;
            }
        })
        .await
        .unwrap();
    }
}

/// Builders left at their default trim outer whitespace from what they receive.
#[tokio::test]
async fn default_builders_trim_received_values() {
    timeout(LIMIT, async {
        // A default server, sent padded values by a preserving client.
        let (client_io, server_io) = duplex(64 * 1024);
        serve(
            &server::conn::http2::Builder::new(WeakScope::detached()),
            ServiceInput::new(server_io),
            ReceivedHeaderValueWhitespace::Trim,
        );
        let mut sender = client(
            HeaderValueWhitespacePolicy::PRESERVE,
            ServiceInput::new(client_io),
        )
        .await;
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("https://example.test/fields")
            .version(Version::HTTP_2)
            .body(body_with_trailer("\tt\t"))
            .unwrap();
        *request.headers_mut() = with_cases(HeaderMap::new());
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // A default client, sent padded values by a preserving server.
        let (client_io, server_io) = duplex(64 * 1024);
        serve(
            &server::conn::http2::Builder::new(WeakScope::detached())
                .with_header_value_whitespace(HeaderValueWhitespacePolicy::PRESERVE),
            ServiceInput::new(server_io),
            ReceivedHeaderValueWhitespace::Preserve,
        );
        let (mut sender, connection) = http2::Builder::new(WeakScope::detached())
            .handshake(ServiceInput::new(client_io))
            .await
            .unwrap();
        tokio::spawn(connection);
        let response = sender.send_request(get("/csp")).await.unwrap();
        assert_fields(response.headers(), ReceivedHeaderValueWhitespace::Trim);
    })
    .await
    .unwrap();
}

/// A policy in the server connection's context parameters overrides the builder's.
#[tokio::test]
async fn server_context_params_override_the_builder_policy() {
    timeout(LIMIT, async {
        let (client_io, server_io) = duplex(64 * 1024);
        let server_io = ServiceInput::new(server_io);
        server_io.extensions().insert(H2ServerContextParams {
            header_value_whitespace: Some(HeaderValueWhitespacePolicy::PRESERVE),
            ..Default::default()
        });
        serve(
            &server::conn::http2::Builder::new(WeakScope::detached()),
            server_io,
            ReceivedHeaderValueWhitespace::Preserve,
        );
        let mut sender = client(
            HeaderValueWhitespacePolicy::PRESERVE,
            ServiceInput::new(client_io),
        )
        .await;
        let response = sender.send_request(get("/csp")).await.unwrap();
        assert_fields(response.headers(), ReceivedHeaderValueWhitespace::Preserve);
    })
    .await
    .unwrap();
}

/// The low-level client leaves trimming to its caller: unless it preserves outer
/// whitespace, sending a value with it fails.
#[tokio::test]
async fn the_low_level_client_refuses_untrimmed_values_unless_preserving() {
    for policy in [
        HeaderValueWhitespacePolicy::STRICT,
        HeaderValueWhitespacePolicy::PRESERVE,
    ] {
        let (client_io, server_io) = duplex(64 * 1024);
        let origin = tokio::spawn(async move {
            let mut origin = h2_server::Builder::new()
                .with_header_value_whitespace(HeaderValueWhitespacePolicy::PRESERVE)
                .handshake::<_, Bytes>(ServiceInput::new(server_io))
                .await
                .unwrap();
            while let Some(Ok((request, mut reply))) = origin.accept().await {
                assert_eq!(request.headers()["x-a"], " v ");
                reply.send_response(Response::new(()), true).unwrap();
            }
        });
        let (client, conn) = h2_client::Builder::new()
            .with_header_value_whitespace(policy)
            .handshake::<_, Bytes>(ServiceInput::new(client_io))
            .await
            .unwrap();
        tokio::spawn(conn);
        let mut client = client.ready().await.unwrap();
        let request = |value: &'static [u8]| {
            rama_http_types::Request::builder()
                .uri("https://example.test/")
                .header("x-a", HeaderValue::from_bytes(value).unwrap())
                .body(())
                .unwrap()
        };
        let sent = client.send_request(request(b" v "), true);
        if policy == HeaderValueWhitespacePolicy::STRICT {
            sent.unwrap_err();
        } else {
            let (response, _) = sent.unwrap();
            assert_eq!(response.await.unwrap().status(), StatusCode::OK);
        }
        drop(client);
        origin.abort();
    }
}
