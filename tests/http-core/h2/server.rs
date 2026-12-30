#![deny(warnings)]

use h2_support::prelude::*;
use rama::{
    ServiceInput,
    extensions::{Extension, ExtensionsRef},
    http::proto::HeaderValueWhitespacePolicy,
};
use rama_core::futures::StreamExt;
use tokio::io::AsyncWriteExt;

const SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
const SETTINGS_ACK: &[u8] = &[0, 0, 0, 4, 1, 0, 0, 0, 0];

#[tokio::test]
async fn read_preface_in_multiple_frames() {
    h2_support::trace_init!();

    let mock = mock_io::Builder::new()
        .read(b"PRI * HTTP/2.0")
        .read(b"\r\n\r\nSM\r\n\r\n")
        .write(SETTINGS)
        .read(SETTINGS)
        .write(SETTINGS_ACK)
        .read(SETTINGS_ACK)
        .build();
    let mock = ServiceInput::new(mock);

    let mut h2 = server::handshake(mock).await.unwrap();

    assert!(h2.next().await.is_none());
}

#[tokio::test]
async fn server_builder_set_max_concurrent_streams() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let mut settings = frame::Settings::default();
    settings.config.max_concurrent_streams = Some(1);

    let client = async move {
        let recv_settings = client.assert_server_handshake().await;
        assert_frame_eq(recv_settings, settings);
        client
            .send_frame(frames::headers(1).request("GET", "https://example.com/"))
            .await;
        client
            .send_frame(frames::headers(3).request("GET", "https://example.com/"))
            .await;
        client
            .send_frame(frames::data(1, &b"hello"[..]).eos())
            .await;
        client.recv_frame(frames::reset(3).refused()).await;
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
    };

    let mut builder = server::Builder::new();
    builder.set_max_concurrent_streams(1);

    let h2 = async move {
        let mut srv = builder.handshake::<_, Bytes>(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::GET);

        let rsp = http::Response::builder().status(200).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, h2).await;
}

#[tokio::test]
async fn consecutive_refusals_survive_write_backpressure() {
    // Enough RST_STREAM frames to fill the codec's 16 KiB write buffer.
    const STREAMS: u32 = 2000;
    // Allow only the initial SETTINGS (15 bytes) and its ACK (9 bytes).
    let (io, mut client) = mock::new_with_write_capacity(24);
    // Exactly one token per refused stream fits the budget.
    let builder = server::Builder::new()
        .with_max_concurrent_streams(0)
        .with_refused_stream_budget(RateBudget::lifetime(STREAMS));

    client.write_preface().await;
    client.send_frame(frame::Settings::default()).await;
    let mut srv = builder.handshake::<_, Bytes>(io).await.unwrap();
    poll_fn(|cx| {
        assert!(srv.poll_accept(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    let mut settings = frame::Settings::default();
    settings.config.max_concurrent_streams = Some(0);
    client.recv_frame(settings).await;
    client.recv_frame(frame::Settings::ack()).await;
    client.send_frame(frame::Settings::ack()).await;

    for n in 0..STREAMS {
        client
            .send_frame(
                frames::headers(2 * n + 1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
    }

    // Processing the requests fills the codec; a refusal it cannot buffer
    // stalls the reads behind it for as long as the writer stays blocked.
    // The yields refill the reader's cooperative budget between polls.
    for _ in 0..64 {
        poll_fn(|cx| {
            assert!(srv.poll_accept(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        tokio::task::yield_now().await;
    }
    assert!(client.peer_write_blocked());
    assert_ne!(client.unread_by_peer(), 0, "read past a refusal it holds");

    client.unbounded_bytes().await;
    join(
        async move {
            for n in 0..STREAMS {
                client.recv_frame(frames::reset(2 * n + 1).refused()).await;
            }
            // Also detect a duplicated refusal after the expected sequence.
            client.ping_pong([42; 8]).await;
        },
        async move {
            assert!(srv.next().await.is_none());
        },
    )
    .await;
}

#[tokio::test]
async fn server_builder_header_table_size() {
    h2_support::trace_init!();

    for size in [0, 10000] {
        let (io, mut client) = mock::new();

        let mut expected = frame::Settings::default();
        expected.config.header_table_size = Some(size);

        let client = async move {
            let recv_settings = client.assert_server_handshake().await;
            assert_frame_eq(recv_settings, expected);
            client
                .send_frame(
                    frames::headers(1)
                        .request("GET", "https://example.com/")
                        .eos(),
                )
                .await;
            client
                .recv_frame(frames::headers(1).response(200).eos())
                .await;
        };

        let mut builder = server::Builder::new();
        builder.set_header_table_size(size);

        let h2 = async move {
            let mut srv = builder.handshake::<_, Bytes>(io).await.expect("handshake");
            let (req, mut stream) = srv.next().await.unwrap().unwrap();
            assert_eq!(req.method(), &http::Method::GET);
            stream
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    true,
                )
                .unwrap();
            assert!(srv.next().await.is_none());
        };

        join(client, h2).await;
    }
}

#[tokio::test]
async fn serve_request() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::GET);

        let rsp = http::Response::builder().status(200).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn serve_connect() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(
                frames::headers(1)
                    // CONNECT targets are authority-form; native `Uri::parse`
                    // (what `&str: TryInto<Uri>` uses) only reads absolute/
                    // relative-ref URIs, so build the authority-form URI here.
                    .request(
                        "CONNECT",
                        rama::net::uri::Uri::parse_authority_form("localhost:80").unwrap(),
                    )
                    .eos(),
            )
            .await;
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::CONNECT);

        let rsp = http::Response::builder().status(200).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn serve_connect_tunnel_data_is_not_request_content() {
    h2_support::trace_init!();

    for extended in [false, true] {
        for content_length in ["0", "1", "100"] {
            let (io, mut client) = mock::new();

            let client = async move {
                client.assert_server_handshake().await;
                let pseudo = if extended {
                    frame::Pseudo::request(
                        Method::CONNECT,
                        &uri::Uri::from_static("http://localhost/tunnel"),
                        Protocol::from_static("websocket").into(),
                    )
                } else {
                    frame::Pseudo::request(
                        Method::CONNECT,
                        &uri::Uri::parse_authority_form("localhost:443").unwrap(),
                        None,
                    )
                };
                client
                    .send_frame(
                        frames::headers(1)
                            .pseudo(pseudo)
                            .field("content-length", content_length),
                    )
                    .await;
                client.recv_frame(frames::headers(1).response(200)).await;
                client
                    .send_frame(frames::data(1, &b"hello"[..]).eos())
                    .await;
                client
                    .recv_frame(frames::data(1, &b"received"[..]).eos())
                    .await;
            };

            let server = async move {
                let mut builder = server::Builder::new();
                if extended {
                    builder.set_enable_connect_protocol();
                }
                let mut srv = builder.handshake::<_, Bytes>(io).await.unwrap();
                let (req, mut response) = srv.next().await.unwrap().unwrap();
                assert_eq!(req.method(), Method::CONNECT);
                assert_eq!(req.headers()["content-length"], content_length);
                let mut body = req.into_body();
                let mut send = response.send_response(Response::new(()), false).unwrap();
                let exchange = async move {
                    assert_eq!(body.data().await.unwrap().unwrap(), &b"hello"[..]);
                    assert!(body.data().await.is_none());
                    send.send_data(Bytes::from_static(b"received"), true)
                        .unwrap();
                };
                let mut connection = Box::pin(async move {
                    assert!(srv.next().await.is_none());
                });
                connection.drive(exchange).await;
                connection.await;
            };

            tokio::time::timeout(std::time::Duration::from_secs(5), join(client, server))
                .await
                .expect("CONNECT tunnel exchange timed out");
        }
    }
}

#[tokio::test]
async fn serve_connect_rejects_malformed_content_length() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();
    let client = async move {
        client.assert_server_handshake().await;
        client
            .send_frame(
                frames::headers(1)
                    .request(
                        Method::CONNECT,
                        uri::Uri::parse_authority_form("localhost:443").unwrap(),
                    )
                    .field("content-length", "invalid"),
            )
            .await;
        client
            .recv_frame(frames::headers(1).response(400).eos())
            .await;
    };
    let server = async move {
        let mut srv = server::Builder::new()
            .handshake::<_, Bytes>(io)
            .await
            .unwrap();
        assert!(srv.next().await.is_none());
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), join(client, server))
        .await
        .expect("malformed CONNECT request timed out");
}

#[tokio::test]
async fn push_request() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        client
            .assert_server_handshake_with_settings(
                frames::settings().with_max_concurrent_streams(100),
            )
            .await;
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client
            .recv_frame(
                frames::push_promise(1, 2).request("GET", "https://http2.akamai.com/style.css"),
            )
            .await;
        client
            .recv_frame(frames::headers(2).response(200).eos())
            .await;
        client
            .recv_frame(
                frames::push_promise(1, 4).request("GET", "https://http2.akamai.com/style2.css"),
            )
            .await;
        client
            .recv_frame(frames::headers(4).response(200).eos())
            .await;
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::GET);

        // Promise stream 2
        let mut pushed_s2 = {
            let req = http::Request::builder()
                .method("GET")
                .uri("https://http2.akamai.com/style.css")
                .body(())
                .unwrap();
            stream.push_request(req).unwrap()
        };

        // Promise stream 4 and push response headers
        {
            let req = http::Request::builder()
                .method("GET")
                .uri("https://http2.akamai.com/style2.css")
                .body(())
                .unwrap();
            let rsp = http::Response::builder().status(200).body(()).unwrap();
            stream
                .push_request(req)
                .unwrap()
                .send_response(rsp, true)
                .unwrap();
        }

        // Push response to stream 2
        {
            let rsp = http::Response::builder().status(200).body(()).unwrap();
            pushed_s2.send_response(rsp, true).unwrap();
        }

        // Send response for stream 1
        let rsp = http::Response::builder().status(200).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

/// A PUSH_PROMISE needs an open request stream (RFC 9113 §8.4): a closed or reset one errors
/// without reaching the peer.
#[tokio::test]
async fn push_request_needs_an_open_stream() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        client
            .assert_server_handshake_with_settings(
                frames::settings().with_max_concurrent_streams(100),
            )
            .await;
        for id in [1, 3] {
            client
                .send_frame(
                    frames::headers(id)
                        .request("GET", "https://example.com/")
                        .eos(),
                )
                .await;
        }
        client.send_frame(frames::reset(3).cancel()).await;
        client
            .send_frame(
                frames::headers(5)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
        // The refused promises spent no stream id.
        client
            .recv_frame(frames::push_promise(5, 2).request("GET", "https://example.com/style.css"))
            .await;
        client
            .recv_frame(frames::headers(2).response(200).eos())
            .await;
        client
            .recv_frame(frames::headers(5).response(200).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (_req, mut answered) = srv.next().await.unwrap().unwrap();
        let (_req, mut reset) = srv.next().await.unwrap().unwrap();
        // Frames are read in order: the reset of stream 3 came before this request.
        let (_req, mut last) = srv.next().await.unwrap().unwrap();

        let pushed = || {
            http::Request::builder()
                .method("GET")
                .uri("https://example.com/style.css")
                .body(())
                .unwrap()
        };
        let ok = || http::Response::builder().status(200).body(()).unwrap();

        answered.send_response(ok(), true).unwrap();
        answered.push_request(pushed()).unwrap_err();
        reset.push_request(pushed()).unwrap_err();
        last.push_request(pushed())
            .unwrap()
            .send_response(ok(), true)
            .unwrap();
        last.send_response(ok(), true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

/// RFC 9113 §8.2.2: `TE` is only allowed in requests, so it is never sent in a response.
#[tokio::test]
async fn response_with_te_is_rejected_before_send() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (_req, mut stream) = srv.next().await.unwrap().unwrap();
        let with_te = |status| {
            http::Response::builder()
                .status(status)
                .header("te", "trailers")
                .body(())
                .unwrap()
        };
        let err = stream.send_informational(with_te(103)).unwrap_err();
        assert_eq!(err.to_string(), "user error: malformed headers");
        let err = stream.send_response(with_te(200), true).unwrap_err();
        assert_eq!(err.to_string(), "user error: malformed headers");
        let ok = http::Response::builder().status(200).body(()).unwrap();
        stream.send_response(ok, true).unwrap();
        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn push_request_disabled() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        client
            .assert_server_handshake_with_settings(frames::settings().with_disable_push())
            .await;
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::GET);

        // attempt to push - expect failure
        let req = http::Request::builder()
            .method("GET")
            .uri("https://http2.akamai.com/style.css")
            .body(())
            .unwrap();
        stream
            .push_request(req)
            .expect_err("push_request should error");

        // send normal response
        let rsp = http::Response::builder().status(200).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn push_request_against_concurrency() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        client
            .assert_server_handshake_with_settings(
                frames::settings().with_max_concurrent_streams(1),
            )
            .await;
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client
            .recv_frame(
                frames::push_promise(1, 2).request("GET", "https://http2.akamai.com/style.css"),
            )
            .await;
        client.recv_frame(frames::headers(2).response(200)).await;
        client
            .recv_frame(
                frames::push_promise(1, 4).request("GET", "https://http2.akamai.com/style2.css"),
            )
            .await;
        client.recv_frame(frames::data(2, &b""[..]).eos()).await;
        client
            .recv_frame(frames::headers(4).response(200).eos())
            .await;
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::GET);

        // Promise stream 2 and start response (concurrency limit reached)
        let mut s2_tx = {
            let req = http::Request::builder()
                .method("GET")
                .uri("https://http2.akamai.com/style.css")
                .body(())
                .unwrap();
            let mut pushed_stream = stream.push_request(req).unwrap();
            let rsp = http::Response::builder().status(200).body(()).unwrap();
            pushed_stream.send_response(rsp, false).unwrap()
        };

        // Promise stream 4 and push response
        {
            let pushed_req = http::Request::builder()
                .method("GET")
                .uri("https://http2.akamai.com/style2.css")
                .body(())
                .unwrap();
            let rsp = http::Response::builder().status(200).body(()).unwrap();
            stream
                .push_request(pushed_req)
                .unwrap()
                .send_response(rsp, true)
                .unwrap();
        }

        // Send and finish response for stream 1
        {
            let rsp = http::Response::builder().status(200).body(()).unwrap();
            stream.send_response(rsp, true).unwrap();
        }

        // Finish response for stream 2 (at which point stream 4 will be sent)
        s2_tx.send_data(vec![0; 0].into(), true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn push_request_with_data() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        client
            .assert_server_handshake_with_settings(
                frames::settings().with_max_concurrent_streams(100),
            )
            .await;
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client.recv_frame(frames::headers(1).response(200)).await;
        client
            .recv_frame(
                frames::push_promise(1, 2).request("GET", "https://http2.akamai.com/style.css"),
            )
            .await;
        client.recv_frame(frames::headers(2).response(200)).await;
        client.recv_frame(frames::data(1, &b""[..]).eos()).await;
        client.recv_frame(frames::data(2, &b"\x00"[..]).eos()).await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::GET);

        // Start response to stream 1
        let mut s1_tx = {
            let rsp = http::Response::builder().status(200).body(()).unwrap();
            stream.send_response(rsp, false).unwrap()
        };

        // Promise stream 2, push response headers and send data
        {
            let pushed_req = http::Request::builder()
                .method("GET")
                .uri("https://http2.akamai.com/style.css")
                .body(())
                .unwrap();
            let rsp = http::Response::builder().status(200).body(()).unwrap();
            let mut push_tx = stream
                .push_request(pushed_req)
                .unwrap()
                .send_response(rsp, false)
                .unwrap();
            // Make sure nothing can queue our pushed stream before we have the PushPromise sent
            push_tx.send_data(vec![0; 1].into(), true).unwrap();
            push_tx.reserve_capacity(1);
        }

        // End response for stream 1
        s1_tx.send_data(vec![0; 0].into(), true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn push_request_between_data() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        client
            .assert_server_handshake_with_settings(
                frames::settings().with_max_concurrent_streams(100),
            )
            .await;
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client.recv_frame(frames::headers(1).response(200)).await;
        client.recv_frame(frames::data(1, &b""[..])).await;
        client
            .recv_frame(
                frames::push_promise(1, 2).request("GET", "https://http2.akamai.com/style.css"),
            )
            .await;
        client
            .recv_frame(frames::headers(2).response(200).eos())
            .await;
        client.recv_frame(frames::data(1, &b""[..]).eos()).await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::GET);

        // Push response to stream 1 and send some data
        let mut s1_tx = {
            let rsp = http::Response::builder().status(200).body(()).unwrap();
            let mut tx = stream.send_response(rsp, false).unwrap();
            tx.send_data(vec![0; 0].into(), false).unwrap();
            tx
        };

        // Promise stream 2 and push response headers
        {
            let pushed_req = http::Request::builder()
                .method("GET")
                .uri("https://http2.akamai.com/style.css")
                .body(())
                .unwrap();
            let rsp = http::Response::builder().status(200).body(()).unwrap();
            stream
                .push_request(pushed_req)
                .unwrap()
                .send_response(rsp, true)
                .unwrap();
        }

        // End response for stream 1
        s1_tx.send_data(vec![0; 0].into(), true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[test]
fn accept_with_pending_connections_after_socket_close() {}

#[tokio::test]
async fn recv_invalid_authority() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let bad_auth = util::byte_str("not:a/good authority");
    let mut bad_headers: frame::Headers = frames::headers(1)
        .request("GET", "https://example.com/")
        .eos()
        .into();
    bad_headers.pseudo_mut().authority = Some(bad_auth);

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client.send_frame(bad_headers).await;
        client.recv_frame(frames::headers(1).response(400)).await;
        client.recv_frame(frames::reset(1).protocol_error()).await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn recv_connection_header() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let req = |id, name, val| {
        frames::headers(id)
            .request("GET", "https://example.com/")
            .field(name, val)
            .eos()
    };

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        // one at a time: each answer and its reset arrive before the next request
        let cases = [
            (1, "connection", "foo"),
            (3, "keep-alive", "5"),
            (5, "proxy-connection", "bar"),
            (7, "transfer-encoding", "chunked"),
            (9, "upgrade", "HTTP/2"),
        ];
        for (id, name, value) in cases {
            client.send_frame(req(id, name, value)).await;
            client.recv_frame(frames::headers(id).response(400)).await;
            client.recv_frame(frames::reset(id).protocol_error()).await;
        }
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn sends_reset_no_error_when_req_body_is_dropped() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(frames::headers(1).request("POST", "https://example.com/"))
            .await;
        // server responded with data before consuming POST-request's body, resulting in `RST_STREAM(NO_ERROR)`.
        client.recv_frame(frames::headers(1).response(200)).await;
        client.recv_frame(frames::data(1, vec![0; 16384])).await;
        client
            .recv_frame(frames::data(1, vec![0; 16384]).eos())
            .await;
        client
            .recv_frame(frames::reset(1).reason(Reason::NO_ERROR))
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        {
            let (req, mut stream) = srv.next().await.unwrap().unwrap();
            assert_eq!(req.method(), &http::Method::POST);

            let rsp = http::Response::builder().status(200).body(()).unwrap();
            let mut tx = stream.send_response(rsp, false).unwrap();
            tx.send_data(vec![0; 16384 * 2].into(), true).unwrap();
        }
        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn early_response_no_error_resets_do_not_draw_on_the_refused_stream_budget() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);

        // Leave each request body open so dropping it after the response
        // schedules an early-response NO_ERROR reset. More of them than the budget covers.
        for id in [1, 3, 5] {
            client
                .send_frame(frames::headers(id).request("POST", "https://example.com/"))
                .await;
            client.recv_frame(frames::headers(id).response(200)).await;
            client.recv_frame(frames::data(id, "ok").eos()).await;
            client
                .recv_frame(frames::reset(id).reason(Reason::NO_ERROR))
                .await;
        }

        // The connection must still accept and complete another request.
        client
            .send_frame(
                frames::headers(7)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client
            .recv_frame(frames::headers(7).response(200).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::Builder::new()
            .with_refused_stream_budget(RateBudget::lifetime(1))
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");

        for _ in 0..3 {
            let (_req, mut stream) = srv.next().await.unwrap().unwrap();
            let rsp = http::Response::builder().status(200).body(()).unwrap();
            let mut tx = stream.send_response(rsp, false).unwrap();
            tx.send_data(Bytes::from_static(b"ok"), true).unwrap();
        }

        let (_req, mut stream) = srv.next().await.unwrap().unwrap();
        let rsp = http::Response::builder().status(200).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();
        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn no_error_response_body_delivered_before_rst() {
    // When a server sends a large response body and drops the request
    // body without reading it, NO_ERROR is scheduled. The response DATA
    // must still be delivered.
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(frames::headers(1).request("POST", "https://example.com/"))
            .await;
        client.recv_frame(frames::headers(1).response(200)).await;
        client.recv_frame(frames::data(1, vec![0; 16384])).await;
        client.recv_frame(frames::data(1, vec![0; 16384])).await;
        client.recv_frame(frames::data(1, vec![0; 16384])).await;
        client.recv_frame(frames::data(1, vec![0; 16383])).await;
        // These window updates allow the full response to be delivered.
        client.send_frame(frames::window_update(0, 65535)).await;
        client.send_frame(frames::window_update(1, 65535)).await;
        client.recv_frame(frames::data(1, vec![0; 16384])).await;
        client.recv_frame(frames::data(1, vec![0; 16384])).await;
        client.recv_frame(frames::data(1, vec![0; 1]).eos()).await;
        client
            .recv_frame(frames::reset(1).reason(Reason::NO_ERROR))
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        {
            let (req, mut stream) = srv.next().await.unwrap().unwrap();
            assert_eq!(req.method(), &http::Method::POST);

            let rsp = http::Response::builder().status(200).body(()).unwrap();
            let mut tx = stream.send_response(rsp, false).unwrap();
            // Response body larger than the stream window. The first 65535 bytes
            // are sent immediately, and the remaining bytes wait for the client's
            // WINDOW_UPDATE.
            tx.send_data(vec![0; 16384 * 6].into(), true).unwrap();
        }
        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn abrupt_shutdown() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(frames::headers(1).request("POST", "https://example.com/"))
            .await;
        client.recv_frame(frames::go_away(1).internal_error()).await;
        client.recv_eof().await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, tx) = srv.next().await.unwrap().expect("server receives request");

        let req_fut = async move {
            let body = util::concat(req.into_body()).await;
            drop(tx);
            let err = body.expect_err("request body should error");
            assert_eq!(
                err.reason(),
                Some(Reason::INTERNAL_ERROR),
                "streams should be also error with user's reason",
            );
        };

        srv.abrupt_shutdown(Reason::INTERNAL_ERROR);

        let srv_fut = async move {
            poll_fn(move |cx| srv.poll_closed(cx))
                .await
                .expect("server");
        };

        join(req_fut, srv_fut).await;
    };

    join(client, srv).await;
}

#[tokio::test]
async fn graceful_shutdown() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        // 2^31 - 1 = 2147483647
        // Note: not using a constant in the library because library devs
        // can be unsmart.
        client.recv_frame(frames::go_away(2147483647)).await;
        client.recv_frame(frames::ping(frame::Ping::SHUTDOWN)).await;
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
        // Pretend this stream was sent while the GOAWAY was in flight
        client
            .send_frame(frames::headers(3).request("POST", "https://example.com/"))
            .await;
        client
            .send_frame(frames::ping(frame::Ping::SHUTDOWN).pong())
            .await;
        client.recv_frame(frames::go_away(3)).await;
        // streams sent after GOAWAY receive no response
        client
            .send_frame(frames::headers(7).request("GET", "https://example.com/"))
            .await;
        client.send_frame(frames::data(7, "").eos()).await;
        client.send_frame(frames::data(3, "").eos()).await;
        client
            .recv_frame(frames::headers(3).response(200).eos())
            .await;
        client.recv_eof().await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();
        assert_eq!(req.method(), &http::Method::GET);

        srv.graceful_shutdown();

        let rsp = http::Response::builder().status(200).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();

        let (req, mut stream) = srv.next().await.unwrap().unwrap();
        assert_eq!(req.method(), &http::Method::POST);
        let body = req.into_parts().1;

        let body = async move {
            let buf = util::concat(body).await.unwrap();
            assert!(buf.is_empty());

            let rsp = http::Response::builder().status(200).body(()).unwrap();
            stream.send_response(rsp, true).unwrap();
        };

        let mut srv = Box::pin(async move {
            assert!(srv.next().await.is_none(), "unexpected request");
        });
        srv.drive(body).await;
        srv.await;
    };

    join(client, srv).await;
}

#[tokio::test]
async fn goaway_even_if_client_sent_goaway() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(
                frames::headers(5)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        // Ping-pong so as to wait until server gets req
        client.ping_pong([0; 8]).await;
        client.send_frame(frames::go_away(0)).await;
        // 2^31 - 1 = 2147483647
        // Note: not using a constant in the library because library devs
        // can be unsmart.
        client.recv_frame(frames::go_away(2147483647)).await;
        client.recv_frame(frames::ping(frame::Ping::SHUTDOWN)).await;
        client
            .recv_frame(frames::headers(5).response(200).eos())
            .await;
        client
            .send_frame(frames::ping(frame::Ping::SHUTDOWN).pong())
            .await;
        client.recv_frame(frames::go_away(5)).await;
        client.recv_eof().await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();
        assert_eq!(req.method(), &http::Method::GET);

        srv.graceful_shutdown();

        let rsp = http::Response::builder().status(200).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();

        assert!(srv.next().await.is_none(), "unexpected request");
    };

    join(client, srv).await;
}

#[tokio::test]
async fn client_goaway_does_not_kill_remote_initiated_streams() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        // Client sends a request on stream 1
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        // Receive response headers (no END_STREAM)
        client.recv_frame(frames::headers(1).response(200)).await;
        // Client sends GOAWAY(0)
        client.send_frame(frames::go_away(0)).await;
        // Server should still be able to send the response body
        client
            .recv_frame(frames::data(1, "the response body").eos())
            .await;
        // Server sends its own GOAWAY and closes
        client.recv_frame(frames::go_away(1)).await;
        client.recv_eof().await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();
        assert_eq!(req.method(), &http::Method::GET);

        // Send response headers without END_STREAM
        let rsp = http::Response::builder().status(200).body(()).unwrap();
        let mut tx = stream.send_response(rsp, false).unwrap();

        // Drive the connection while sending the body.
        // The yields ensure the connection processes the client's GOAWAY
        // before we attempt to send data.
        let send_body = async {
            // First yield: connection flushes headers. Client receives them
            // and sends GOAWAY(0).
            tokio::task::yield_now().await;
            // Second yield: connection reads and processes GOAWAY(0).
            // Before the fix, stream 1 was killed here.
            tokio::task::yield_now().await;
            // Send response body. Before the fix, this failed because
            // stream 1 was incorrectly closed by recv_go_away.
            tx.send_data("the response body".into(), true).unwrap();
        };

        let mut srv = Box::pin(async move {
            assert!(srv.next().await.is_none(), "unexpected request");
        });
        srv.drive(send_body).await;
        srv.await;
    };

    join(client, srv).await;
}

#[tokio::test]
async fn sends_reset_cancel_when_res_body_is_dropped() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client.recv_frame(frames::headers(1).response(200)).await;
        client.recv_frame(frames::reset(1).cancel()).await;
        client
            .send_frame(
                frames::headers(3)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client.recv_frame(frames::headers(3).response(200)).await;
        // CANCEL means "stream is no longer needed" (RFC 9113 §7). Buffered DATA
        // is discarded and RST_STREAM is sent immediately.
        client.recv_frame(frames::reset(3).cancel()).await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        {
            let (req, mut stream) = srv.next().await.unwrap().unwrap();

            assert_eq!(req.method(), &http::Method::GET);

            let rsp = http::Response::builder().status(200).body(()).unwrap();
            stream.send_response(rsp, false).unwrap();
            // SendStream dropped
        }
        {
            let (_req, mut stream) = srv.next().await.unwrap().unwrap();
            let rsp = http::Response::builder().status(200).body(()).unwrap();
            let mut tx = stream.send_response(rsp, false).unwrap();
            tx.send_data(vec![0; 10].into(), false).unwrap();
            // no send_data with eos
        }

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn too_big_headers_sends_431() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_frame_eq(settings, frames::settings().with_max_header_list_size(64));
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .field("some-header", "some-value")
                    .eos(),
            )
            .await;
        client
            .recv_frame(frames::headers(1).response(431).eos())
            .await;
        idle_ms(10).await;
    };

    let srv = async move {
        let mut srv = server::Builder::new()
            .with_max_header_list_size(64)
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");

        let req = srv.next().await;
        assert!(req.is_none(), "req is {req:?}");
    };

    join(client, srv).await;
}

#[tokio::test]
async fn too_big_headers_sends_reset_after_431_if_not_eos() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_frame_eq(settings, frames::settings().with_max_header_list_size(64));
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .field("some-header", "some-value"),
            )
            .await;
        client
            .recv_frame(frames::headers(1).response(431).eos())
            .await;
        client.recv_frame(frames::reset(1).protocol_error()).await;
    };

    let srv = async move {
        let mut srv = server::Builder::new()
            .with_max_header_list_size(64)
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");

        let req = srv.next().await;
        assert!(req.is_none(), "req is {req:?}");
    };

    join(client, srv).await;
}

/// A HEADERS frame with END_HEADERS for a GET of `https://example.com/` plus `extra`.
fn raw_request_headers(stream_id: u8, end_stream: bool, extra: &[u8]) -> Vec<u8> {
    let mut block = b"\x82\x87\x84\x01\x0bexample.com".to_vec();
    block.extend_from_slice(extra);
    let flags = if end_stream { 0x05 } else { 0x04 };
    let mut frame = vec![0, 0, block.len() as u8, 0x01, flags, 0, 0, 0, stream_id];
    frame.extend_from_slice(&block);
    frame
}

#[tokio::test]
async fn malformed_request_heads_get_400_and_cost_only_their_stream() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        client.assert_server_handshake().await;
        // invalid value, invalid name, outer whitespace: each one a malformed request
        let cases: [(u8, &[u8]); 3] = [
            (1, b"\x40\x03x-a\x03a\x01b"),
            (3, b"\x00\x03X-B\x01v"),
            (5, b"\x00\x03x-c\x02v "),
        ];
        for (id, extra) in cases {
            client
                .send_bytes(&raw_request_headers(id, true, extra))
                .await;
            client
                .recv_frame(frames::headers(id as u32).response(400))
                .await;
            client
                .recv_frame(frames::reset(id as u32).protocol_error())
                .await;
        }
        // without END_STREAM the stream is reset after the answer
        client
            .send_bytes(&raw_request_headers(7, false, b"\xBE"))
            .await;
        client
            .recv_frame(frames::headers(7).response(400).eos())
            .await;
        client.recv_frame(frames::reset(7).protocol_error()).await;
        // the connection, and its HPACK state, still serve the next request
        client
            .send_bytes(&raw_request_headers(9, true, b"\x00\x03x-d\x02ok"))
            .await;
        client
            .recv_frame(frames::headers(9).response(200).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::Builder::new()
            .with_header_value_whitespace(HeaderValueWhitespacePolicy::STRICT)
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");
        let (req, mut respond) = srv.next().await.unwrap().unwrap();
        assert_eq!(req.headers()["x-d"], "ok");
        respond.send_response(Response::new(()), true).unwrap();
        assert!(srv.next().await.is_none());
        assert_eq!(srv.num_refused_streams(), 4);
    };

    join(client, srv).await;
}

/// A raw frame of `kind` with `flags` on `stream_id`.
fn raw_frame(kind: u8, flags: u8, stream_id: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut frame = vec![
        (len >> 16) as u8,
        (len >> 8) as u8,
        len as u8,
        kind,
        flags,
        0,
        0,
        0,
        stream_id,
    ];
    frame.extend_from_slice(payload);
    frame
}

#[tokio::test]
async fn terminal_hpack_errors_send_compression_goaway() {
    for wire in [
        raw_frame(1, 0x05, 1, b"\x82\x20"),
        [
            raw_frame(1, 0x01, 1, b"\x82"),
            raw_frame(9, 0x04, 1, b"\x20"),
        ]
        .concat(),
        raw_frame(1, 0x05, 1, b"\x00"),
        [
            raw_frame(1, 0x01, 1, b"\x82\x00"),
            raw_frame(9, 0x04, 1, b""),
        ]
        .concat(),
    ] {
        let (io, mut client) = mock::new();
        let client = async move {
            client.assert_server_handshake().await;
            client.send_bytes(&wire).await;
            client
                .recv_frame(frames::go_away(0).reason(Reason::COMPRESSION_ERROR))
                .await;
        };
        let srv = async move {
            let mut srv = server::handshake(io).await.expect("handshake");
            let err = srv.next().await.unwrap().expect_err("server");
            assert!(err.is_go_away());
            assert_eq!(err.reason(), Some(Reason::COMPRESSION_ERROR));
        };
        join(client, srv).await;
    }
}

/// Each kind of malformed request is answered with 400 before its stream ends, also when
/// the field block spans CONTINUATION frames, whose HPACK updates still apply.
#[tokio::test]
async fn every_malformed_request_gets_400() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        client.assert_server_handshake().await;
        let authority = b"\x01\x0bexample.com".as_slice();
        let cases: [&[&[u8]]; 7] = [
            // connection-specific field
            &[b"\x82\x87\x84", authority, b"\x00\x0aconnection\x05close"],
            // `te` other than trailers
            &[b"\x82\x87\x84", authority, b"\x00\x02te\x04gzip"],
            // pseudo-header after a regular field
            &[b"\x82\x87", authority, b"\x00\x03x-a\x01v\x84"],
            // repeated pseudo-header
            &[b"\x82\x87\x84\x84", authority],
            // missing `:method`
            &[b"\x87\x84", authority],
            // `:status` in a request
            &[b"\x82\x87\x84\x88", authority],
            // unparsable content-length
            &[b"\x82\x87\x84", authority, b"\x00\x0econtent-length\x03abc"],
        ];
        let mut id = 1u8;
        for case in cases {
            client
                .send_bytes(&raw_frame(1, 0x05, id, &case.concat()))
                .await;
            client
                .recv_frame(frames::headers(u32::from(id)).response(400))
                .await;
            client
                .recv_frame(frames::reset(u32::from(id)).protocol_error())
                .await;
            id += 2;
        }
        // a malformed first frame, then a CONTINUATION indexing `x-q: v`
        let first = [
            &b"\x82\x87\x84"[..],
            authority,
            b"\x40\x0aconnection\x05close",
        ]
        .concat();
        client.send_bytes(&raw_frame(1, 0x01, id, &first)).await;
        client
            .send_bytes(&raw_frame(9, 0x04, id, b"\x40\x03x-q\x01v"))
            .await;
        client
            .recv_frame(frames::headers(u32::from(id)).response(400))
            .await;
        client
            .recv_frame(frames::reset(u32::from(id)).protocol_error())
            .await;
        id += 2;
        // the indexed `x-q: v` is where the peer put it
        let next = [&b"\x82\x87\x84"[..], authority, b"\xbe"].concat();
        client.send_bytes(&raw_frame(1, 0x05, id, &next)).await;
        client
            .recv_frame(frames::headers(u32::from(id)).response(200).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::Builder::new()
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");
        let (req, mut respond) = srv.next().await.unwrap().unwrap();
        assert_eq!(req.headers()["x-q"], "v");
        respond.send_response(Response::new(()), true).unwrap();
        assert!(srv.next().await.is_none());
        assert_eq!(srv.num_refused_streams(), 8);
    };

    join(client, srv).await;
}

#[tokio::test]
async fn abusive_headers_send_goaway() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_frame_eq(settings, frames::settings().with_max_header_list_size(64));
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .field("x-abuse", "a".repeat(200))
                    .eos(),
            )
            .await;
        client
            .recv_frame(frames::go_away(0).calm().data("header_list_way_too_large"))
            .await;
    };

    let srv = async move {
        let mut srv = server::Builder::new()
            .with_max_header_list_size(64)
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");

        let err = srv.next().await.unwrap().expect_err("server");
        assert!(err.is_go_away());
        assert!(err.is_library());
        assert_eq!(err.reason(), Some(Reason::ENHANCE_YOUR_CALM));
    };

    join(client, srv).await;
}

#[tokio::test]
async fn too_many_continuation_frames_sends_goaway() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_frame_eq(
            settings,
            frames::settings().with_max_header_list_size(1024 * 32),
        );

        // the mock impl automatically splits into CONTINUATION frames if the
        // headers are too big for one frame. So without a max header list size
        // set, we'll send a bunch of headers that will eventually get nuked.
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .field("a".repeat(10_000), "b".repeat(10_000))
                    .field("c".repeat(10_000), "d".repeat(10_000))
                    .field("e".repeat(10_000), "f".repeat(10_000))
                    .field("g".repeat(10_000), "h".repeat(10_000))
                    .field("i".repeat(10_000), "j".repeat(10_000))
                    .field("k".repeat(10_000), "l".repeat(10_000))
                    .field("m".repeat(10_000), "n".repeat(10_000))
                    .field("o".repeat(10_000), "p".repeat(10_000))
                    .field("y".repeat(10_000), "z".repeat(10_000)),
            )
            .await;
        client
            .recv_frame(frames::go_away(0).calm().data("too_many_continuations"))
            .await;
    };

    let srv = async move {
        let mut srv = server::Builder::new()
            // should mean ~3 continuation
            .with_max_header_list_size(1024 * 32)
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");

        let err = srv.next().await.unwrap().expect_err("server");
        assert!(err.is_go_away());
        assert!(err.is_library());
        assert_eq!(err.reason(), Some(Reason::ENHANCE_YOUR_CALM));
    };

    join(client, srv).await;
}

/// Every Content-Length line counts (RFC 9110 §8.6), as on HTTP/1 and HTTP/3: lines that
/// disagree reset the stream before it reaches the service; equal ones hold the body to them.
#[tokio::test]
async fn every_content_length_line_counts() {
    h2_support::trace_init!();
    for (lengths, accepted) in [(["5", "100"], false), (["5", "5"], true)] {
        let (io, mut client) = mock::new();
        let client = async move {
            let settings = client.assert_server_handshake().await;
            assert_default_settings!(settings);
            client
                .send_frame(
                    frames::headers(1)
                        .request("POST", "https://a.b")
                        .field("content-length", lengths[0])
                        .field("content-length", lengths[1]),
                )
                .await;
            client
                .send_frame(frames::data(1, &b"hello"[..]).eos())
                .await;
            if accepted {
                client
                    .recv_frame(frames::headers(1).response(200).eos())
                    .await;
            } else {
                client
                    .recv_frame(frames::headers(1).response(400).eos())
                    .await;
            }
            idle_ms(10).await;
        };
        let srv = async move {
            let mut srv = server::Builder::new()
                .handshake::<_, Bytes>(io)
                .await
                .expect("handshake");
            if accepted {
                let (req, mut stream) = srv.next().await.unwrap().unwrap();
                let mut body = req.into_body();
                assert_eq!(body.data().await.unwrap().unwrap(), &b"hello"[..]);
                assert!(body.data().await.is_none());
                stream
                    .send_response(rama::http::Response::new(()), true)
                    .unwrap();
                assert!(srv.next().await.is_none());
            } else {
                assert!(srv.next().await.is_none_or(|result| result.is_err()));
            }
        };
        join(client, srv).await;
    }
}

#[tokio::test]
async fn pending_accept_recv_illegal_content_length_data() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(
                frames::headers(1)
                    .request("POST", "https://a.b")
                    .field("content-length", "1"),
            )
            .await;
        client
            .send_frame(frames::data(1, &b"hello"[..]).eos())
            .await;
        client.recv_frame(frames::reset(1).protocol_error()).await;
        idle_ms(10).await;
    };

    let srv = async move {
        let mut srv = server::Builder::new()
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");

        let _req = srv.next().await.expect("req").expect("is_ok");
    };

    join(client, srv).await;
}

#[tokio::test]
async fn poll_reset() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        idle_ms(10).await;
        client.send_frame(frames::reset(1).cancel()).await;
    };

    let srv = async move {
        let mut srv = server::Builder::new()
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");
        let (_req, mut tx) = srv.next().await.expect("server").unwrap();
        let conn = async move {
            let req = srv.next().await;
            assert!(req.is_none(), "no second request");
        };
        join(conn, async move {
            let reason = poll_fn(move |cx| tx.poll_reset(cx))
                .await
                .expect("poll_reset");
            assert_eq!(reason, Reason::CANCEL);
        })
        .await;
    };
    join(client, srv).await;
}

#[tokio::test]
async fn poll_reset_io_error() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);

        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        idle_ms(10).await;
    };

    let srv = async move {
        let mut srv = server::Builder::new()
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");

        let (_req, mut tx) = srv.next().await.expect("server").unwrap();
        let conn = async move {
            let req = srv.next().await;
            assert!(req.is_none(), "no second request");
        };
        join(conn, async move {
            poll_fn(move |cx| tx.poll_reset(cx))
                .await
                .expect_err("poll_reset should error")
        })
        .await;
    };

    join(client, srv).await;
}

#[tokio::test]
async fn poll_reset_after_send_response_is_user_error() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client.recv_frame(frames::headers(1).response(200)).await;
        client
            .recv_frame(
                // After the error, our server will drop the handles,
                // meaning we receive a RST_STREAM here.
                frames::reset(1).cancel(),
            )
            .await;
        idle_ms(10).await;
    };

    let srv = async move {
        let mut srv = server::Builder::new()
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");

        let (_req, mut tx) = srv.next().await.expect("server").expect("request");
        let conn = async move {
            let req = srv.next().await;
            assert!(req.is_none(), "no second request");
        };
        tx.send_response(Response::new(()), false)
            .expect("response");
        drop(_req);
        join(
            async {
                poll_fn(move |cx| tx.poll_reset(cx))
                    .await
                    .expect_err("poll_reset should error")
            },
            conn,
        )
        .await;
    };

    join(client, srv).await;
}

#[tokio::test]
async fn server_error_on_unclean_shutdown() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let srv = server::Builder::new().handshake::<_, Bytes>(io);

    client.write_all(b"PRI *").await.expect("write");
    drop(client);

    srv.await.expect_err("should error");
}

#[tokio::test]
async fn server_error_on_status_in_request() {
    h2_support::trace_init!();

    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(frames::headers(1).status(StatusCode::OK))
            .await;
        client
            .recv_frame(frames::headers(1).response(400).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn request_without_authority() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "/just-a-path")
                    .scheme("http")
                    .eos(),
            )
            .await;
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();
        assert_eq!(req.uri().path_or_root(), "/just-a-path");

        let rsp = Response::new(());
        stream.send_response(rsp, true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn serve_when_request_in_response_extensions() {
    use std::sync::Arc;

    #[derive(Debug, Clone, Extension)]
    struct OriginRequestSnapshot {
        _request: Arc<http::Request<RecvStream>>,
    }

    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        let rsp = http::Response::new(());
        rsp.extensions().insert(OriginRequestSnapshot {
            _request: Arc::new(req),
        });
        stream.send_response(rsp, true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn send_reset_explicitly() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client
            .recv_frame(frames::reset(1).reason(Reason::ENHANCE_YOUR_CALM))
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (_req, mut stream) = srv.next().await.unwrap().unwrap();

        stream.send_reset(Reason::ENHANCE_YOUR_CALM);

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn explicit_resets_do_not_draw_on_the_refused_stream_budget() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);
        for s in (1..9).step_by(2) {
            client
                .send_frame(
                    frames::headers(s)
                        .request("GET", "https://example.com/")
                        .eos(),
                )
                .await;
            client
                .recv_frame(frames::reset(s).reason(Reason::INTERNAL_ERROR))
                .await;
        }
    };

    let srv = async move {
        let mut srv = server::Builder::new()
            .with_refused_stream_budget(RateBudget::lifetime(3))
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");

        for _s in (1..9).step_by(2) {
            let (_req, mut stream) = srv.next().await.unwrap().unwrap();
            stream.send_reset(Reason::INTERNAL_ERROR);
        }

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn refused_requests_draw_on_the_refused_stream_budget() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_frame_eq(settings, frames::settings().with_max_concurrent_streams(0));
        for id in [1, 3, 5] {
            client
                .send_frame(
                    frames::headers(id)
                        .request("GET", "https://example.com/")
                        .eos(),
                )
                .await;
            if id < 5 {
                client.recv_frame(frames::reset(id).refused()).await;
            } else {
                client
                    .recv_frame(frames::go_away(0).calm().data("too_many_refused_streams"))
                    .await;
            }
        }
    };

    let srv = async move {
        let mut conn = server::Builder::new()
            .with_max_concurrent_streams(0)
            .with_refused_stream_budget(RateBudget::lifetime(2))
            .handshake::<_, Bytes>(io)
            .await
            .unwrap();
        let err = conn.next().await.unwrap().unwrap_err();
        assert!(err.is_go_away());
        assert!(err.is_library());
        assert_eq!(err.reason(), Some(Reason::ENHANCE_YOUR_CALM));
    };

    join(client, srv).await;
}

#[tokio::test]
async fn extended_connect_protocol_disabled_by_default() {
    h2_support::trace_init!();

    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;

        assert_eq!(settings.config.enable_connect_protocol, None);

        client
            .send_frame(frames::headers(1).pseudo(frame::Pseudo::request(
                Method::CONNECT,
                &uri::Uri::from_static("http://bread/baguette"),
                Protocol::from_static("the-bread-protocol").into(),
            )))
            .await;

        client
            .recv_frame(frames::headers(1).response(400).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");

        poll_fn(move |cx| srv.poll_closed(cx))
            .await
            .expect("server");
    };

    join(client, srv).await;
}

#[tokio::test]
async fn extended_connect_protocol_enabled_during_handshake() {
    h2_support::trace_init!();

    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;

        assert_eq!(
            settings.config.enable_connect_protocol.map(|v| v != 0),
            Some(true)
        );

        client
            .send_frame(frames::headers(1).pseudo(frame::Pseudo::request(
                Method::CONNECT,
                &uri::Uri::from_static("http://bread/baguette"),
                Protocol::from_static("the-bread-protocol").into(),
            )))
            .await;

        client.recv_frame(frames::headers(1).response(200)).await;
    };

    let srv = async move {
        let mut builder = server::Builder::new();

        builder.set_enable_connect_protocol();

        let mut srv = builder.handshake::<_, Bytes>(io).await.expect("handshake");

        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(
            req.extensions()
                .get_ref::<rama::http::proto::ext::Protocol>(),
            Some(&rama::http::proto::ext::Protocol::from_static(
                "the-bread-protocol"
            ))
        );

        let rsp = Response::new(());
        stream.send_response(rsp, false).unwrap();

        poll_fn(move |cx| srv.poll_closed(cx))
            .await
            .expect("server");
    };

    join(client, srv).await;
}

#[tokio::test]
async fn reject_pseudo_protocol_on_non_connect_request() {
    h2_support::trace_init!();

    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;

        assert_eq!(
            settings.config.enable_connect_protocol.map(|v| v != 0),
            Some(true)
        );

        client
            .send_frame(frames::headers(1).pseudo(frame::Pseudo::request(
                Method::GET,
                &uri::Uri::from_static("http://bread/baguette"),
                Some(Protocol::from_static("the-bread-protocol")),
            )))
            .await;

        client
            .recv_frame(frames::headers(1).response(400).eos())
            .await;
    };

    let srv = async move {
        let mut builder = server::Builder::new();

        builder.set_enable_connect_protocol();

        let mut srv = builder.handshake::<_, Bytes>(io).await.expect("handshake");

        assert!(srv.next().await.is_none());

        poll_fn(move |cx| srv.poll_closed(cx))
            .await
            .expect("server");
    };

    join(client, srv).await;
}

#[tokio::test]
async fn reject_extended_connect_request_without_scheme() {
    h2_support::trace_init!();

    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;

        assert_eq!(
            settings.config.enable_connect_protocol.map(|v| v != 0),
            Some(true)
        );

        client
            .send_frame(frames::headers(1).pseudo(frame::Pseudo {
                method: Method::CONNECT.into(),
                path: util::byte_str("/").into(),
                protocol: Protocol::from_static("the-bread-protocol").into(),
                ..Default::default()
            }))
            .await;

        client
            .recv_frame(frames::headers(1).response(400).eos())
            .await;
    };

    let srv = async move {
        let mut builder = server::Builder::new();

        builder.set_enable_connect_protocol();

        let mut srv = builder.handshake::<_, Bytes>(io).await.expect("handshake");

        assert!(srv.next().await.is_none());

        poll_fn(move |cx| srv.poll_closed(cx))
            .await
            .expect("server");
    };

    join(client, srv).await;
}

#[tokio::test]
async fn reject_extended_connect_request_without_path() {
    h2_support::trace_init!();

    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;

        assert_eq!(
            settings.config.enable_connect_protocol.map(|v| v != 0),
            Some(true)
        );

        client
            .send_frame(frames::headers(1).pseudo(frame::Pseudo {
                method: Method::CONNECT.into(),
                scheme: util::byte_str("https").into(),
                protocol: Protocol::from_static("the-bread-protocol").into(),
                ..Default::default()
            }))
            .await;

        client
            .recv_frame(frames::headers(1).response(400).eos())
            .await;
    };

    let srv = async move {
        let mut builder = server::Builder::new();

        builder.set_enable_connect_protocol();

        let mut srv = builder.handshake::<_, Bytes>(io).await.expect("handshake");

        assert!(srv.next().await.is_none());

        poll_fn(move |cx| srv.poll_closed(cx))
            .await
            .expect("server");
    };

    join(client, srv).await;
}

#[tokio::test]
async fn reject_informational_status_header_in_request() {
    h2_support::trace_init!();

    let (io, mut client) = mock::new();

    let client = async move {
        _ = client.assert_server_handshake().await;

        let status_code = 128;
        assert!(
            StatusCode::from_u16(status_code)
                .unwrap()
                .is_informational()
        );

        client
            .send_frame(frames::headers(1).response(status_code))
            .await;

        client
            .recv_frame(frames::headers(1).response(400).eos())
            .await;
    };

    let srv = async move {
        let builder = server::Builder::new();
        let mut srv = builder.handshake::<_, Bytes>(io).await.expect("handshake");

        poll_fn(move |cx| srv.poll_closed(cx))
            .await
            .expect("server");
    };

    join(client, srv).await;
}

#[tokio::test]
async fn client_drop_connection_without_close_notify() {
    h2_support::trace_init!();

    let (io, mut client) = mock::new();
    let client = async move {
        let _recv_settings = client.assert_server_handshake().await;
        client
            .send_frame(frames::headers(1).request("GET", "https://example.com/"))
            .await;
        client.send_frame(frames::data(1, &b"hello"[..])).await;
        client.recv_frame(frames::headers(1).response(200)).await;

        client.close_without_notify(); // Client closed without notify causing UnexpectedEof
    };

    let mut builder = server::Builder::new();
    builder.set_max_concurrent_streams(1);

    let h2 = async move {
        let mut srv = builder.handshake::<_, Bytes>(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::GET);

        let rsp = http::Response::builder().status(200).body(()).unwrap();
        stream.send_response(rsp, false).unwrap();

        // Step the conn state forward and hitting the EOF
        // But we have no outstanding request from client to be satisfied, so we should not return
        // an error
        poll_fn(|cx| srv.poll_closed(cx)).await.unwrap();
    };

    join(client, h2).await;
}

#[tokio::test]
async fn init_window_size_smaller_than_default_should_use_default_before_ack() {
    h2_support::trace_init!();

    let (io, mut client) = mock::new();
    let client = async move {
        // Client can send in some data before ACK;
        // Server needs to make sure the Recv stream has default window size
        // as per https://datatracker.ietf.org/doc/html/rfc9113#name-initial-flow-control-window
        client.write_preface().await;
        client
            .send(frame::Settings::default().into())
            .await
            .unwrap();
        client.next().await.expect("unexpected EOF").unwrap();
        client
            .send_frame(frames::headers(1).request("GET", "https://example.com/"))
            .await;
        client.send_frame(frames::data(1, &b"hello"[..])).await;
        client.send(frame::Settings::ack().into()).await.unwrap();
        client.next().await;
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
    };

    let mut builder = server::Builder::new();
    builder.set_max_concurrent_streams(1);
    builder.set_initial_window_size(1);
    let h2 = async move {
        let mut srv = builder.handshake::<_, Bytes>(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::GET);

        let rsp = http::Response::builder().status(200).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();

        // Drive the state forward
        poll_fn(|cx| srv.poll_closed(cx)).await.unwrap();
    };

    join(client, h2).await;
}

#[tokio::test]
async fn remote_reset_does_not_panic_connection_driver() {
    h2_support::trace_init!();

    const ADVERSARIAL_WIRE: &[u8] = &[
        // Client connection preface.
        0x50, 0x52, 0x49, 0x20, 0x2a, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2f, 0x32, 0x2e, 0x30, 0x0d,
        0x0a, 0x0d, 0x0a, 0x53, 0x4d, 0x0d, 0x0a, 0x0d, 0x0a,
        // SETTINGS len=0, flags=0, stream=0.
        0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Unknown frame type 0x87, len=5, flags=0xc1, stream=257.
        0x00, 0x00, 0x05, 0x87, 0xc1, 0x00, 0x00, 0x01, 0x01, 0x05, 0x94, 0x05, 0x01, 0x00,
        // Unknown frame type 0xc1, len=0, flags=0x94, stream=1281.
        0x00, 0x00, 0x00, 0xc1, 0x94, 0x00, 0x00, 0x05, 0x01,
        // HEADERS len=4, flags=END_STREAM | END_HEADERS, stream=4353.
        0x00, 0x00, 0x04, 0x01, 0x05, 0x00, 0x00, 0x11, 0x01, 0x83, 0x87, 0x01, 0x00,
        // RST_STREAM len=4, flags=0x05, stream=4353.
        0x00, 0x00, 0x04, 0x03, 0x05, 0x00, 0x00, 0x11, 0x01, 0x83, 0x87, 0x01, 0x00,
        // HEADERS len=5, flags=0xf6, stream=4353.
        0x00, 0x00, 0x05, 0x01, 0xf6, 0x00, 0x00, 0x11, 0x01, 0x01, 0x94, 0x00, 0x3d, 0x01,
        // PUSH_PROMISE len=5, flags=0xf6, stream=4353.
        0x00, 0x00, 0x05, 0x05, 0xf6, 0x00, 0x00, 0x11, 0x01, 0x3d, 0x94, 0x81, 0x00, 0x95,
        // HEADERS len=0, flags=END_STREAM | END_HEADERS, stream=4353.
        0x00, 0x00, 0x00, 0x01, 0x05, 0x00, 0x00, 0x11, 0x01,
    ];

    let (mut client_io, server_io) = tokio::io::duplex(256 * 1024);
    let server_task = tokio::spawn(async move {
        let Ok(mut server) = server::handshake(ServiceInput::new(server_io)).await else {
            return;
        };

        while let Some(result) = server.next().await {
            drop(result);
        }
    });

    client_io
        .write_all(ADVERSARIAL_WIRE)
        .await
        .expect("write adversarial wire");
    drop(client_io);

    tokio::time::timeout(std::time::Duration::from_secs(1), server_task)
        .await
        .expect("server task timed out")
        .expect("server task panicked");
}

#[tokio::test]
async fn goaway_discards_queued_push_promise() {
    let (io, mut client) = mock::new();

    let send_request = async {
        client.assert_server_handshake().await;
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
    };
    let accept_request = async {
        let mut srv = server::handshake(io).await.unwrap();
        let (_, stream) = srv.next().await.unwrap().unwrap();
        (srv, stream)
    };
    let ((), (mut srv, mut stream)) = join(send_request, accept_request).await;

    let request = http::Request::builder()
        .uri("https://example.com/style.css")
        .body(())
        .unwrap();
    let _pushed = stream.push_request(request).unwrap();
    // Deliver GOAWAY before polling the server again to flush the promise.
    client.send_frame(frames::go_away(0)).await;
    stream.send_response(http::Response::new(()), true).unwrap();

    let receive_response = async {
        client
            .recv_frame(frames::headers(1).response(200).eos())
            .await;
        client.recv_frame(frames::go_away(1)).await;
        client.recv_eof().await;
    };
    let close_server = async move {
        assert!(srv.next().await.is_none());
    };
    join(receive_response, close_server).await;
}
