//! Exercise the relay before it has seen a request, using raw peers and a paused clock.
#![expect(clippy::unwrap_used, reason = "wire assertions in test fixtures")]

use rama_core::{
    Service,
    error::BoxError,
    extensions::ExtensionsRef,
    graceful::{Cause, Scope},
    io::Bridge,
};
use rama_http::{Request, StatusCode, Version, conn::TargetHttpVersion};
use rama_http_backend::proxy::mitm::HttpMitmRelay;
use rama_http_core::{h2, server::conn::IdleTimeout};
use rama_net::{http::server::peek::H2_MAGIC_PREFIX, test_utils::client::MockSocket};
use rama_utils::octets::kib;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

const SECOND: Duration = Duration::from_secs(1);
const SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
const H1: &[u8] = b"POST /test HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n";

struct Relay {
    scope: Scope,
    client: DuplexStream,
    origin: DuplexStream,
    task: JoinHandle<Result<(), BoxError>>,
}

fn relay(target: Option<Version>, configure: impl FnOnce(&mut HttpMitmRelay)) -> Relay {
    let scope = Scope::new();
    let mut relay = HttpMitmRelay::new(scope.clone_weak());
    configure(&mut relay);
    let (client, ingress) = duplex(kib(64));
    let (egress, origin) = duplex(kib(64));
    let egress = MockSocket::new(egress);
    if let Some(target) = target {
        egress.extensions().insert(TargetHttpVersion(target));
    }
    let task = tokio::spawn(async move {
        relay
            .serve(Bridge::io(MockSocket::new(ingress), egress))
            .await
    });
    Relay {
        scope,
        client,
        origin,
        task,
    }
}

async fn assert_no_bytes(mut origin: DuplexStream) {
    let mut bytes = vec![];
    timeout(SECOND, origin.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(bytes.is_empty(), "unexpected egress bytes: {bytes:?}");
}

#[tokio::test(start_paused = true)]
async fn idle_and_empty_eof_close_without_contacting_the_origin() {
    for eof in [false, true] {
        let mut r = relay(None, |_| {});
        let start = Instant::now();
        if eof {
            r.client.shutdown().await.unwrap();
        }
        timeout(11 * SECOND, r.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            start.elapsed(),
            if eof { Duration::ZERO } else { 10 * SECOND }
        );
        assert_no_bytes(r.origin).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_fragmented_http1_request_keeps_its_original_head_deadline() {
    for rest in [b"OST".as_slice(), b"RI *"] {
        let mut r = relay(None, |_| {});
        let start = Instant::now();
        r.client.write_all(b"P").await.unwrap();
        sleep(9 * SECOND).await;
        r.client.write_all(rest).await.unwrap();
        let err = timeout(2 * SECOND, r.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(rama_core::error::is_timeout_error(&*err), "{err:?}");
        assert_eq!(start.elapsed(), 10 * SECOND);
        assert_no_bytes(r.origin).await;
    }
}

#[tokio::test(start_paused = true)]
async fn slow_http1_and_worker_handoff_preserve_the_first_request() {
    for handoff in [false, true] {
        for split in [0, 1] {
            let mut r = relay(None, |_| {});
            r.client.write_all(&H1[..split]).await.unwrap();
            sleep(6 * SECOND).await;
            if handoff {
                r.scope.cancel(Cause::Handoff);
                tokio::task::yield_now().await;
            }
            r.client.write_all(&H1[split..]).await.unwrap();
            let mut line = [0; 21];
            timeout(SECOND, r.origin.read_exact(&mut line))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&line, b"POST /test HTTP/1.1\r\n");
            r.origin
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut status = [0; 12];
            timeout(SECOND, r.client.read_exact(&mut status))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&status, b"HTTP/1.1 200");
            drop(r.client);
            drop(r.origin);
            timeout(SECOND, r.task).await.unwrap().unwrap().unwrap();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_preface_and_settings_do_not_spend_the_origin_budget() {
    let mut r = relay(None, |_| {});
    sleep(6 * SECOND).await;
    for byte in H2_MAGIC_PREFIX {
        r.client.write_u8(*byte).await.unwrap();
        tokio::task::yield_now().await;
    }
    sleep(6 * SECOND).await;
    r.client.write_all(SETTINGS).await.unwrap();
    let mut preface = [0; H2_MAGIC_PREFIX.len()];
    timeout(SECOND, r.origin.read_exact(&mut preface))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&preface, H2_MAGIC_PREFIX);
    r.origin.write_all(SETTINGS).await.unwrap();
    let mut header = [0; 9];
    timeout(SECOND, r.client.read_exact(&mut header))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(header[3], 4);
    r.task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_configured_h2_first_request_window_is_not_restarted() {
    for delay in [0, 9] {
        let r = relay(None, |relay| {
            relay.h2_mut().set_idle_timeout(IdleTimeout::DEFAULT);
        });
        let start = Instant::now();
        sleep(delay * SECOND).await;
        let (_sender, conn) = h2::client::handshake(MockSocket::new(r.client))
            .await
            .unwrap();
        let driver = tokio::spawn(conn);
        let mut origin = h2::server::handshake(MockSocket::new(r.origin))
            .await
            .unwrap();
        timeout(12 * SECOND, async {
            tokio::select! {
                result = driver => result.unwrap().unwrap(),
                stream = origin.accept() => assert!(stream.is_none()),
            }
        })
        .await
        .unwrap();
        assert!(
            (10 * SECOND..=11 * SECOND).contains(&start.elapsed()),
            "{:?}",
            start.elapsed()
        );
        timeout(SECOND, r.task).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_interrupts_each_stage_even_without_a_settings_deadline() {
    for target in [None, Some(Version::HTTP_2)] {
        for abort in [false, true] {
            for stage in 0..3 {
                let mut r = relay(target, |relay| {
                    relay.set_eager_peer_settings_timeout(Duration::MAX);
                });
                if stage >= 1 {
                    r.client.write_all(H2_MAGIC_PREFIX).await.unwrap();
                }
                if stage == 2 {
                    r.client.write_all(SETTINGS).await.unwrap();
                    timeout(SECOND, r.origin.read_u8()).await.unwrap().unwrap();
                }
                sleep(SECOND).await;
                assert!(!r.task.is_finished());
                if abort {
                    r.scope.abort(Cause::Owner);
                } else {
                    r.scope.cancel(Cause::Owner);
                }
                if stage == 2 && !abort {
                    timeout(SECOND, expect_goaway(&mut r.client)).await.unwrap();
                }
                timeout(3 * SECOND, r.task).await.unwrap().unwrap().unwrap();
                if stage < 2 {
                    assert_no_bytes(r.origin).await;
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn closing_after_the_h2_magic_is_a_normal_disconnect() {
    let mut r = relay(None, |_| {});
    r.client.write_all(H2_MAGIC_PREFIX).await.unwrap();
    drop(r.client);
    timeout(SECOND, r.task).await.unwrap().unwrap().unwrap();
    assert_no_bytes(r.origin).await;
}

#[tokio::test(start_paused = true)]
async fn http1_on_an_h2_target_gets_an_error_without_upstream_bytes() {
    let mut r = relay(Some(Version::HTTP_2), |_| {});
    r.client.write_all(H1).await.unwrap();
    let mut status = [0; 12];
    timeout(SECOND, r.client.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&status, b"HTTP/1.1 502");
    assert_no_bytes(r.origin).await;
    drop(r.client);
    timeout(SECOND, r.task).await.unwrap().unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn h2_on_an_http1_target_answers_all_admitted_streams_without_upstream_bytes() {
    let r = relay(Some(Version::HTTP_11), |_| {});
    let (mut client, conn) = h2::client::handshake(MockSocket::new(r.client))
        .await
        .unwrap();
    let driver = tokio::spawn(conn);
    let mut responses = Vec::new();
    for _ in 0..3 {
        let request = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://example.com/")
            .body(())
            .unwrap();
        responses.push(client.send_request(request, true).unwrap().0);
    }
    for response in responses {
        assert_eq!(
            timeout(SECOND, response).await.unwrap().unwrap().status(),
            StatusCode::BAD_GATEWAY
        );
    }
    assert_no_bytes(r.origin).await;
    timeout(SECOND, driver).await.unwrap().unwrap().unwrap();
    timeout(SECOND, r.task).await.unwrap().unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn reset_during_detection_is_a_normal_disconnect() {
    use rama_core::io::rewind::Rewind;
    let scope = Scope::new();
    let relay = HttpMitmRelay::new(scope.clone_weak());
    let (_client, ingress) = duplex(64);
    let (egress, origin) = duplex(64);
    let ingress = Rewind::from_parts(
        MockSocket::new(ingress),
        Default::default(),
        Some(std::io::ErrorKind::ConnectionReset.into()),
    );
    relay
        .serve(Bridge::io(ingress, MockSocket::new(egress)))
        .await
        .unwrap();
    assert_no_bytes(origin).await;
}

#[tokio::test(start_paused = true)]
async fn stalled_settings_keep_the_deadline_of_a_fragmented_preface() {
    let mut r = relay(None, |_| {});
    let start = Instant::now();
    r.client.write_all(&H2_MAGIC_PREFIX[..4]).await.unwrap();
    sleep(8 * SECOND).await;
    r.client.write_all(&H2_MAGIC_PREFIX[4..]).await.unwrap();
    r.client.write_all(&SETTINGS[..5]).await.unwrap();
    let err = timeout(3 * SECOND, r.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(rama_core::error::is_timeout_error(&*err), "{err:?}");
    assert_eq!(start.elapsed(), 10 * SECOND);
    assert_no_bytes(r.origin).await;
}

#[tokio::test(start_paused = true)]
async fn peek_router_replays_the_preface_and_settings_before_any_request() {
    use rama_net::http::server::HttpPeekRouter;
    let scope = Scope::new();
    let router = HttpPeekRouter::new(HttpMitmRelay::new(scope.clone_weak()));
    let (mut client, ingress) = duplex(1024);
    let (egress, mut origin) = duplex(1024);
    let task = tokio::spawn(async move {
        router
            .serve(Bridge::io(
                MockSocket::new(ingress),
                MockSocket::new(egress),
            ))
            .await
    });
    client.write_all(H2_MAGIC_PREFIX).await.unwrap();
    client.write_all(SETTINGS).await.unwrap();
    let mut preface = [0; H2_MAGIC_PREFIX.len()];
    timeout(SECOND, origin.read_exact(&mut preface))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&preface, H2_MAGIC_PREFIX);
    origin.write_all(SETTINGS).await.unwrap();
    let mut header = [0; 9];
    timeout(SECOND, client.read_exact(&mut header))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(header[3], 4);
    scope.abort(Cause::Owner);
    timeout(SECOND, task).await.unwrap().unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_idle_h2_client_with_an_http1_target_is_drained() {
    for configured in [false, true] {
        let start = Instant::now();
        let r = relay(Some(Version::HTTP_11), |relay| {
            if configured {
                relay.h2_mut().set_idle_timeout(IdleTimeout {
                    first_request: 2 * SECOND,
                    ..IdleTimeout::DEFAULT
                });
            }
        });
        let (_client, conn) = h2::client::handshake(MockSocket::new(r.client))
            .await
            .unwrap();
        let driver = tokio::spawn(conn);
        assert_no_bytes(r.origin).await;
        let budget = if configured {
            2 * SECOND
        } else {
            IdleTimeout::DEFAULT.first_request
        };
        timeout(budget + 2 * SECOND, r.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        timeout(SECOND, driver).await.unwrap().unwrap().unwrap();
        assert!((budget..=budget + SECOND).contains(&start.elapsed()));
    }
}

#[tokio::test(start_paused = true)]
async fn an_inherited_h2_target_cannot_switch_an_http1_connection() {
    let scope = Scope::new();
    let relay = HttpMitmRelay::new(scope.clone_weak());
    let (mut client, ingress) = duplex(1024);
    let (egress, origin) = duplex(1024);
    let ingress = MockSocket::new(ingress);
    ingress
        .extensions()
        .insert(TargetHttpVersion(Version::HTTP_2));
    let task = tokio::spawn(async move {
        relay
            .serve(Bridge::io(ingress, MockSocket::new(egress)))
            .await
    });
    client.write_all(H1).await.unwrap();
    let mut status = [0; 12];
    timeout(SECOND, client.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&status, b"HTTP/1.1 502");
    assert_no_bytes(origin).await;
    drop(client);
    timeout(SECOND, task).await.unwrap().unwrap().unwrap();
}

async fn expect_goaway(client: &mut DuplexStream) {
    loop {
        let mut frame = [0; 9];
        client.read_exact(&mut frame).await.unwrap();
        let size = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
        let mut payload = vec![0; size];
        client.read_exact(&mut payload).await.unwrap();
        if frame[3] == 7 {
            assert_eq!(&payload[4..8], &[0; 4]);
            return;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn graceful_shutdown_bounds_an_unresponsive_h2_peer_even_without_read_deadlines() {
    enum Trigger {
        Eof,
        GoAway,
        Cancel,
    }
    for target in [None, Some(Version::HTTP_2)] {
        for trigger in [Trigger::Eof, Trigger::GoAway, Trigger::Cancel] {
            let mut r = relay(target, |relay| {
                relay.h2_mut().unset_header_read_timeout();
            });
            r.client.write_all(H2_MAGIC_PREFIX).await.unwrap();
            r.client.write_all(SETTINGS).await.unwrap();
            let mut origin = h2::server::handshake(MockSocket::new(r.origin))
                .await
                .unwrap();
            let mut frame = [0; 9];
            timeout(SECOND, r.client.read_exact(&mut frame))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frame[3], 4);
            let mut payload =
                vec![0; u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize];
            r.client.read_exact(&mut payload).await.unwrap();
            match trigger {
                Trigger::Eof => drop(origin),
                Trigger::GoAway => {
                    origin.graceful_shutdown();
                    tokio::spawn(async move { origin.accept().await });
                }
                Trigger::Cancel => r.scope.cancel(Cause::Owner),
            }
            timeout(SECOND, expect_goaway(&mut r.client)).await.unwrap();
            // The client vanishes without acknowledging the drain PING or closing TCP.
            timeout(3 * SECOND, r.task).await.unwrap().unwrap().unwrap();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn graceful_cancel_during_peer_settings_finishes_a_slow_post() {
    for target in [None, Some(Version::HTTP_2)] {
        let r = relay(target, |_| {});
        let (mut client, conn) = h2::client::handshake(MockSocket::new(r.client))
            .await
            .unwrap();
        let driver = tokio::spawn(conn);
        let req = Request::post("https://example.com/pending")
            .version(Version::HTTP_2)
            .body(())
            .unwrap();
        let (response, mut body) = client.send_request(req, false).unwrap();
        body.send_data(rama_core::bytes::Bytes::from_static(b"data"), true)
            .unwrap();
        sleep(Duration::from_millis(100)).await;
        r.scope.cancel(Cause::Owner);
        sleep(Duration::from_millis(100)).await;
        let mut origin = h2::server::handshake(MockSocket::new(r.origin))
            .await
            .unwrap();
        let (req, mut respond) = timeout(SECOND, origin.accept())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(req.method(), "POST");
        assert_eq!(req.into_body().data().await.unwrap().unwrap(), "data");
        // The idle drain budget must not apply while a stream is active.
        sleep(30 * SECOND).await;
        assert!(!r.task.is_finished());
        respond
            .send_response(rama_http::Response::new(()), true)
            .unwrap();
        let (response, next) = timeout(SECOND, async { tokio::join!(response, origin.accept()) })
            .await
            .unwrap();
        assert_eq!(response.unwrap().status(), StatusCode::OK);
        assert!(next.is_none());
        timeout(SECOND, driver).await.unwrap().unwrap().unwrap();
        timeout(SECOND, r.task).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn origin_closing_before_settings_still_delivers_the_gateway_error() {
    for target in [None, Some(Version::HTTP_2)] {
        let mut r = relay(target, |_| {});
        let (mut client, conn) = h2::client::handshake(MockSocket::new(r.client))
            .await
            .unwrap();
        let driver = tokio::spawn(conn);
        let mut preface = [0; H2_MAGIC_PREFIX.len()];
        timeout(SECOND, r.origin.read_exact(&mut preface))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&preface, H2_MAGIC_PREFIX);
        // An HTTP/1-only origin may close as soon as it sees the h2 magic.
        drop(r.origin);
        tokio::task::yield_now().await;
        let req = Request::get("http://example.com/")
            .version(Version::HTTP_2)
            .body(())
            .unwrap();
        let (response, _) = client.send_request(req, true).unwrap();
        assert_eq!(
            timeout(SECOND, response).await.unwrap().unwrap().status(),
            StatusCode::BAD_GATEWAY
        );
        assert!(!client.is_extended_connect_protocol_enabled());
        timeout(SECOND, driver).await.unwrap().unwrap().unwrap();
        timeout(SECOND, r.task).await.unwrap().unwrap().unwrap();
    }
}
