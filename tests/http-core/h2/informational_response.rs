#![deny(warnings)]

use futures::{StreamExt, future::poll_fn};
use h2_support::prelude::*;
use http::{Response, StatusCode};

#[tokio::test]
async fn send_100_continue() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);

        // Send a POST request
        client
            .send_frame(frames::headers(1).request("POST", "https://example.com/"))
            .await;

        // Expect 100 Continue response first
        client
            .recv_frame(frames::headers(1).response(StatusCode::CONTINUE))
            .await;

        // Send request body after receiving 100 Continue
        client
            .send_frame(frames::data(1, &b"request body"[..]).eos())
            .await;

        // Expect final response
        client
            .recv_frame(frames::headers(1).response(StatusCode::OK).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::POST);

        // Send 100 Continue informational response
        let continue_response = Response::builder()
            .status(StatusCode::CONTINUE)
            .body(())
            .unwrap();
        stream.send_informational(continue_response).unwrap();

        // Send final response
        let rsp = Response::builder().status(StatusCode::OK).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn send_103_early_hints() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);

        // Send a GET request
        client
            .send_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;

        // Expect 103 Early Hints response first
        client
            .recv_frame(frames::headers(1).response(StatusCode::EARLY_HINTS).field(
                "link",
                "</style.css>; rel=preload; as=style, </script.js>; rel=preload; as=script",
            ))
            .await;

        // Expect final response
        client
            .recv_frame(frames::headers(1).response(StatusCode::OK).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::GET);

        // Send 103 Early Hints informational response
        let early_hints_response = Response::builder()
            .status(StatusCode::EARLY_HINTS)
            .header(
                "link",
                "</style.css>; rel=preload; as=style, </script.js>; rel=preload; as=script",
            )
            .body(())
            .unwrap();
        stream.send_informational(early_hints_response).unwrap();

        // Send final response
        let rsp = Response::builder().status(StatusCode::OK).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn send_multiple_informational_responses() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);

        client
            .send_frame(frames::headers(1).request("POST", "https://example.com/"))
            .await;

        // Expect 100 Continue
        client
            .recv_frame(frames::headers(1).response(StatusCode::CONTINUE))
            .await;

        client
            .send_frame(frames::data(1, &b"request body"[..]).eos())
            .await;

        // Expect 103 Early Hints
        client
            .recv_frame(
                frames::headers(1)
                    .response(StatusCode::EARLY_HINTS)
                    .field("link", "</style.css>; rel=preload; as=style"),
            )
            .await;

        // Expect final response
        client
            .recv_frame(frames::headers(1).response(StatusCode::OK).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::POST);

        // Send 100 Continue
        let continue_response = Response::builder()
            .status(StatusCode::CONTINUE)
            .body(())
            .unwrap();
        stream.send_informational(continue_response).unwrap();

        // Send 103 Early Hints
        let early_hints_response = Response::builder()
            .status(StatusCode::EARLY_HINTS)
            .header("link", "</style.css>; rel=preload; as=style")
            .body(())
            .unwrap();
        stream.send_informational(early_hints_response).unwrap();

        // Send final response
        let rsp = Response::builder().status(StatusCode::OK).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn invalid_informational_status_returns_error() {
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

        // Should only receive the final response since invalid informational response errors out
        client
            .recv_frame(frames::headers(1).response(StatusCode::OK).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::GET);

        // 200 is not 1xx, and HTTP/2 has no 101 (RFC 9113 §8.6).
        for status in [StatusCode::OK, StatusCode::SWITCHING_PROTOCOLS] {
            let invalid_response = Response::builder().status(status).body(()).unwrap();
            let err = stream.send_informational(invalid_response).unwrap_err();
            assert!(
                err.to_string()
                    .contains("invalid informational status code"),
                "{status}"
            );
        }

        // Send actual final response after error
        let rsp = Response::builder().status(StatusCode::OK).body(()).unwrap();
        stream.send_response(rsp, true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn client_poll_informational_responses_none() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let (sync_sender, sync_receiver) = tokio::sync::oneshot::channel::<()>();

    let srv = async move {
        let recv_settings = srv.assert_client_handshake().await;
        assert_default_settings!(recv_settings);

        srv.recv_frame(
            frames::headers(1)
                .request("GET", "https://example.com/")
                .eos(),
        )
        .await;

        // Send final response directly
        srv.send_frame(frames::headers(1).response(StatusCode::OK))
            .await;

        // The server may not close the stream immediately.
        // Let's simulate this by waiting from client.
        // Continue after the client received the response headers
        tokio::time::timeout(Duration::from_secs(4), sync_receiver)
            .await
            .expect("Client blocked on informational headers")
            .unwrap();
        srv.send_frame(frames::data(1, b"request body").eos()).await;
    };

    let client = async move {
        let (client, connection) = client::handshake(io).await.expect("handshake");

        let request = Request::builder()
            .method("GET")
            .uri("https://example.com/")
            .body(())
            .unwrap();

        let (mut response_future, _) = client
            .ready()
            .await
            .unwrap()
            .send_request(request, true)
            .unwrap();

        tokio::spawn(async move {
            connection.await.expect("connection error");
        });

        // Poll for informational responses
        match poll_fn(|cx| response_future.poll_informational(cx)).await {
            Some(Ok(rsp)) => panic!("Unexpected informational response {rsp:?}"),
            Some(Err(e)) => panic!("Error polling informational: {e:?}"),
            None => (),
        }

        // Let the server continue sending responses
        sync_sender.send(()).unwrap();

        // Get the final response
        let response = response_future.await.expect("response error");
        assert_eq!(response.status(), StatusCode::OK);
        let (_hdr, mut recv_stream) = response.into_parts();
        let data = recv_stream.data().await.unwrap().unwrap();
        assert_eq!("request body", data);
    };

    join(srv, client).await;
}

#[tokio::test]
async fn client_poll_informational_responses() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let srv = async move {
        let recv_settings = srv.assert_client_handshake().await;
        assert_default_settings!(recv_settings);

        srv.recv_frame(
            frames::headers(1)
                .request("GET", "https://example.com/")
                .eos(),
        )
        .await;

        // Send 103 Early Hints
        srv.send_frame(
            frames::headers(1)
                .response(StatusCode::EARLY_HINTS)
                .field("link", "</style.css>; rel=preload"),
        )
        .await;

        // Send final response
        srv.send_frame(frames::headers(1).response(StatusCode::OK).eos())
            .await;
    };

    let client = async move {
        let (client, connection) = client::handshake(io).await.expect("handshake");

        let request = Request::builder()
            .method("GET")
            .uri("https://example.com/")
            .body(())
            .unwrap();

        let (mut response_future, _) = client
            .ready()
            .await
            .unwrap()
            .send_request(request, true)
            .unwrap();

        let conn_fut = async move {
            connection.await.expect("connection error");
        };

        let response_fut = async move {
            // Poll for informational responses
            match poll_fn(|cx| response_future.poll_informational(cx)).await {
                Some(Ok(info_response)) => {
                    assert_eq!(info_response.status(), StatusCode::EARLY_HINTS);
                    assert_eq!(
                        info_response.headers().get("link").unwrap(),
                        "</style.css>; rel=preload"
                    );
                }
                Some(Err(e)) => panic!("Error polling informational: {e:?}"),
                None => (),
            }

            // Get the final response
            let response = response_future.await.expect("response error");
            assert_eq!(response.status(), StatusCode::OK);
        };

        join(conn_fut, response_fut).await;
    };

    join(srv, client).await;
}

#[tokio::test]
async fn informational_responses_with_body_streaming() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let settings = client.assert_server_handshake().await;
        assert_default_settings!(settings);

        client
            .send_frame(frames::headers(1).request("POST", "https://example.com/"))
            .await;

        // Expect 100 Continue
        client
            .recv_frame(frames::headers(1).response(StatusCode::CONTINUE))
            .await;

        client.send_frame(frames::data(1, &b"chunk1"[..])).await;

        // Expect 103 Early Hints while still receiving body
        client
            .recv_frame(
                frames::headers(1)
                    .response(StatusCode::EARLY_HINTS)
                    .field("link", "</resource.js>; rel=preload"),
            )
            .await;

        client
            .send_frame(frames::data(1, &b"chunk2"[..]).eos())
            .await;

        // Expect final response with streaming body
        client
            .recv_frame(frames::headers(1).response(StatusCode::OK))
            .await;

        client
            .recv_frame(frames::data(1, &b"response data"[..]).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (req, mut stream) = srv.next().await.unwrap().unwrap();

        assert_eq!(req.method(), &http::Method::POST);

        // Send 100 Continue
        let continue_response = Response::builder()
            .status(StatusCode::CONTINUE)
            .body(())
            .unwrap();
        stream.send_informational(continue_response).unwrap();

        // Send 103 Early Hints while processing
        let early_hints_response = Response::builder()
            .status(StatusCode::EARLY_HINTS)
            .header("link", "</resource.js>; rel=preload")
            .body(())
            .unwrap();
        stream.send_informational(early_hints_response).unwrap();

        // Send final response with body
        let rsp = Response::builder().status(StatusCode::OK).body(()).unwrap();
        let mut send_stream = stream.send_response(rsp, false).unwrap();

        send_stream.send_data("response data".into(), true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

/// A 1xx only precedes the final response: once that is sent, or the stream reset, it errors
/// without reaching the peer.
#[tokio::test]
async fn informational_only_precedes_the_final_response() {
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
            .send_frame(
                frames::headers(3)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client.send_frame(frames::reset(3).cancel()).await;
        client
            .send_frame(
                frames::headers(5)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
        client
            .recv_frame(frames::headers(1).response(StatusCode::OK))
            .await;
        client
            .recv_frame(frames::headers(5).response(StatusCode::OK).eos())
            .await;
        client.recv_frame(frames::data(1, &b"done"[..]).eos()).await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (_req, mut answered) = srv.next().await.unwrap().unwrap();
        let (_req, mut reset) = srv.next().await.unwrap().unwrap();
        // Frames are read in order: the reset of stream 3 came before this request.
        let (_req, mut last) = srv.next().await.unwrap().unwrap();

        let early_hints = || {
            Response::builder()
                .status(StatusCode::EARLY_HINTS)
                .body(())
                .unwrap()
        };
        let ok = || Response::builder().status(StatusCode::OK).body(()).unwrap();

        let mut body = answered.send_response(ok(), false).unwrap();
        answered.send_informational(early_hints()).unwrap_err();
        body.send_data("done".into(), true).unwrap();
        answered.send_informational(early_hints()).unwrap_err();
        reset.send_informational(early_hints()).unwrap_err();
        last.send_response(ok(), true).unwrap();

        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn informational_after_the_connection_is_gone_errors() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();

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
        accepted_rx.await.unwrap();
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (_req, mut stream) = srv.next().await.unwrap().unwrap();
        accepted_tx.send(()).unwrap();
        assert!(srv.next().await.is_none());
        drop(srv);
        let early_hints = Response::builder()
            .status(StatusCode::EARLY_HINTS)
            .body(())
            .unwrap();
        stream.send_informational(early_hints).unwrap_err();
    };

    join(client, srv).await;
}

/// A final response is never 1xx; the stream still takes its real one after.
#[tokio::test]
async fn final_response_cannot_be_informational() {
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
            .recv_frame(frames::headers(1).response(StatusCode::OK).eos())
            .await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (_req, mut stream) = srv.next().await.unwrap().unwrap();
        for status in [StatusCode::SWITCHING_PROTOCOLS, StatusCode::EARLY_HINTS] {
            let response = Response::builder().status(status).body(()).unwrap();
            let err = stream.send_response(response, true).unwrap_err();
            assert!(
                err.to_string().contains("cannot be informational"),
                "{status}"
            );
        }
        let ok = Response::builder().status(StatusCode::OK).body(()).unwrap();
        stream.send_response(ok, true).unwrap();
        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}

#[tokio::test]
async fn informational_budget_counts_only_queued_bytes_but_all_responses() {
    // Each :status costs 42 decoded bytes. Two fit exactly until a third arrives.
    for (consume, max_count, max_bytes, reset) in [
        (false, 3, None, false),
        (false, 3, Some(126), false),
        (false, 3, Some(125), true),
        (true, 3, Some(84), false),
        (true, 2, Some(84), true),
    ] {
        let (io, mut srv) = mock::new();
        let (release, released) = tokio::sync::oneshot::channel();
        let (done, finished) = tokio::sync::oneshot::channel();
        let peer = async move {
            let settings = srv.assert_client_handshake().await;
            assert_frame_eq(settings, frames::settings().with_max_header_list_size(84));
            srv.recv_frame(
                frames::headers(1)
                    .request("GET", "https://example.com/")
                    .eos(),
            )
            .await;
            let hints = || frames::headers(1).response(StatusCode::EARLY_HINTS);
            srv.send_frame(hints()).await;
            released.await.unwrap();
            srv.send_frame(hints()).await;
            srv.send_frame(hints()).await;
            if reset {
                srv.recv_frame(frames::reset(1).reason(Reason::ENHANCE_YOUR_CALM))
                    .await;
            } else {
                srv.send_frame(frames::headers(1).response(200).eos()).await;
            }
            done.send(()).unwrap();
        };
        let requester = async move {
            let mut builder = client::Builder::new()
                .with_max_header_list_size(84)
                .with_max_informational_responses(max_count);
            if let Some(max) = max_bytes {
                builder.set_max_queued_informational_bytes(max);
            }
            let (mut client, conn) = builder.handshake::<_, Bytes>(io).await.unwrap();
            let (mut response, _) = client
                .send_request(Request::get("https://example.com/").body(()).unwrap(), true)
                .unwrap();
            let check = async move {
                if consume {
                    let hint = poll_fn(|cx| response.poll_informational(cx))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(hint.status(), StatusCode::EARLY_HINTS);
                }
                release.send(()).unwrap();
                finished.await.unwrap();
                if reset {
                    assert_eq!(
                        response.await.unwrap_err().reason(),
                        Some(Reason::ENHANCE_YOUR_CALM)
                    );
                } else {
                    assert_eq!(response.await.unwrap().status(), StatusCode::OK);
                }
            };
            join(conn, check).await.0.unwrap();
        };
        join(peer, requester).await;
    }
}
