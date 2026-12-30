//! Regression e2e: the [`HttpMitmRelay`] must propagate the end of its
//! egress HTTP/2 connection to the ingress HTTP/2 connection.
//!
//! Browsers preconnect (e.g. while the user is typing a URL) and keep idle
//! h2 connections around. Origins close idle connections, a never used one
//! often within seconds. If the relay keeps the ingress connection open,
//! the client sends its next navigation on a connection with nothing
//! behind it and the page fails to load until the user retries.
//!
//! What the relay does instead:
//!
//! - egress gone (EOF or GOAWAY): graceful GOAWAY on ingress, in-flight
//!   ingress streams still finish;
//! - a request the origin provably never processed (it raced the egress
//!   close, the origin's `GOAWAY` did not cover it, or the origin refused
//!   its stream): `RST_STREAM(REFUSED_STREAM)`, safe to retry (RFC 9113
//!   section 8.7);
//! - a failure while egress is still healthy: fail only that stream.
//!
//! Wiring (all in-memory, paused clock):
//!
//!   h2 client --duplex--> relay (ingress h2 -> egress h2) --duplex--> origin

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test fixtures"
)]

use std::{
    future::Future as _,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Poll, Waker},
    time::Duration,
};

use rama_core::{
    Layer, Service,
    bytes::Bytes,
    error::{BoxError, BoxErrorExt as _},
    extensions::ExtensionsRef,
    graceful::{Cause, Scope, attach_scope},
    io::Bridge,
    layer::{ArcLayer, ConsumeErrLayer},
};
use rama_http::layer::follow_redirect::FollowRedirectLayer;
use rama_http_backend::proxy::mitm::{DefaultErrorResponse, HttpMitmRelay};
use rama_http_core::h2::{self, Reason, client as h2_client, server as h2_server};
use rama_http_types::{Request, Response, StatusCode, Version};
use rama_net::{http::TargetHttpVersion, test_utils::client::MockSocket};
use rama_utils::octets::kib;
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_util::sync::{CancellationToken, DropGuard};

/// Relay middleware parks requests with this header until released.
const HOLD_HEADER: &str = "x-test-hold";
/// Same, for requests to this path (e.g. a redirect target).
const HOLD_PATH: &str = "/held";
/// Relay middleware fails requests with this header on its own.
const FAIL_HEADER: &str = "x-test-fail";

/// How long an origin keeps a never used connection open.
const ORIGIN_IDLE_CLOSE: Duration = Duration::from_secs(5);

type OriginConn = h2_server::Connection<MockSocket, Bytes>;
type OriginStream = (
    rama_http_types::Request<h2::RecvStream>,
    h2_server::SendResponse<Bytes>,
);

#[derive(Debug, Clone, Copy)]
enum OriginClose {
    /// Transport EOF without any h2 frame.
    Eof,
    /// Graceful `GOAWAY(NO_ERROR)`.
    GoAway,
}

/// Relay middleware wrapping the test gate.
#[derive(Debug, Clone, Copy)]
enum Middleware {
    /// Egress errors reach the relay, like production relay middleware.
    Propagate,
    /// Like the relay's default middleware: errors become a `502`.
    ConsumeErrors,
    CustomError,
    /// Follows redirects, so one request can make several egress hops.
    FollowRedirects,
}

#[derive(Debug, Clone, Copy)]
enum EgressMode {
    /// Egress ALPN said h2: egress handshake before ingress is served.
    Eager,
    /// No version hint: use the client preface to start the egress handshake.
    Inferred,
}

#[derive(Clone)]
struct GateLayer {
    arrived: Arc<watch::Sender<bool>>,
    release: watch::Receiver<bool>,
}

impl<S> Layer<S> for GateLayer {
    type Service = Gate<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Gate {
            inner,
            gates: self.clone(),
        }
    }
}

#[derive(Clone, ExtensionsRef)]
struct Gate<S> {
    inner: S,
    gates: GateLayer,
}

impl<S> Service<Request> for Gate<S>
where
    S: Service<Request, Output = Response, Error: Into<BoxError>>,
{
    type Output = Response;
    type Error = BoxError;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        if req.headers().contains_key(FAIL_HEADER) {
            return Err(BoxError::from_static_str("middleware refused request"));
        }
        if req.headers().contains_key(HOLD_HEADER) || req.uri().to_string().ends_with(HOLD_PATH) {
            self.gates.arrived.send_replace(true);
            let mut release = self.gates.release.clone();
            release
                .wait_for(|released| *released)
                .await
                .expect("test holds the release sender");
            // paused clock: only elapses once all other tasks are idle,
            // so the egress h2 stack has fully seen the origin close
            sleep(Duration::from_millis(10)).await;
        }
        self.inner.serve(req).await.map_err(Into::into)
    }
}

/// Holds the relay future unpolled while paused.
#[derive(Default)]
struct PollGate {
    paused: AtomicBool,
    waker: parking_lot::Mutex<Option<Waker>>,
}

impl PollGate {
    fn resume(&self) {
        self.paused.store(false, Ordering::Release);
        if let Some(waker) = self.waker.lock().take() {
            waker.wake();
        }
    }
}

struct Harness {
    client: h2_client::SendRequest<Bytes>,
    client_conn: JoinHandle<Result<(), h2::Error>>,
    relay: JoinHandle<Result<(), BoxError>>,
    origin: Option<oneshot::Receiver<OriginConn>>,
    arrived: watch::Receiver<bool>,
    release: watch::Sender<bool>,
    _shutdown: DropGuard,
    poll_gate: Arc<PollGate>,
}

async fn harness(mode: EgressMode) -> Harness {
    harness_with(mode, Middleware::Propagate).await
}

async fn harness_with(mode: EgressMode, middleware: Middleware) -> Harness {
    harness_with_grace(mode, middleware, None).await
}

async fn harness_with_grace(
    mode: EgressMode,
    middleware: Middleware,
    grace: Option<Duration>,
) -> Harness {
    harness_in_scope(mode, middleware, grace, None).await
}

/// As [`harness_with_grace`], with `ingress_scope` in the ingress connection's extensions.
async fn harness_in_scope(
    mode: EgressMode,
    middleware: Middleware,
    grace: Option<Duration>,
    ingress_scope: Option<Scope>,
) -> Harness {
    let (client_stream, relay_ingress_stream) = tokio::io::duplex(kib(64));
    let (relay_egress_stream, origin_stream) = tokio::io::duplex(kib(64));

    let token = CancellationToken::new();
    let graceful = Scope::new().with_signal(token.clone().cancelled_owned());

    let (origin_tx, origin_rx) = oneshot::channel();
    tokio::spawn(async move {
        let conn = h2_server::handshake(MockSocket::new(origin_stream))
            .await
            .expect("origin h2 handshake");
        assert!(origin_tx.send(conn).is_ok(), "test awaits the origin");
    });

    let (arrived_tx, arrived) = watch::channel(false);
    let (release, release_rx) = watch::channel(false);
    let gate = GateLayer {
        arrived: Arc::new(arrived_tx),
        release: release_rx,
    };

    let egress = MockSocket::new(relay_egress_stream);
    if matches!(mode, EgressMode::Eager) {
        egress
            .extensions()
            .insert(TargetHttpVersion(Version::HTTP_2));
    }

    let relay_scope = graceful.clone_weak();
    let relay_work = async move {
        let relay = HttpMitmRelay::new(relay_scope).maybe_with_grace(grace);
        let ingress = MockSocket::new(relay_ingress_stream);
        if let Some(scope) = ingress_scope {
            attach_scope(ingress.extensions(), &scope);
        }
        let io = Bridge::io(ingress, egress);
        match middleware {
            Middleware::Propagate => {
                relay
                    .with_http_middleware((gate, ArcLayer::new()))
                    .serve(io)
                    .await
            }
            Middleware::CustomError => {
                relay
                    .with_error_response(|ctx| {
                        assert_eq!(
                            ctx.reason,
                            rama_http_backend::proxy::mitm::RelayErrorReason::NeverProcessed
                        );
                        let response = rama_http::Response::new(rama_http::Body::empty());
                        response
                            .extensions()
                            .insert(rama_http_types::proto::h2::ext::ResetStream(Reason::CANCEL));
                        response
                    })
                    .with_http_middleware((gate, ArcLayer::new()))
                    .serve(io)
                    .await
            }
            Middleware::ConsumeErrors => {
                relay
                    .with_http_middleware((
                        ConsumeErrLayer::trace_as_debug()
                            .with_response(DefaultErrorResponse::new()),
                        gate,
                        ArcLayer::new(),
                    ))
                    .serve(io)
                    .await
            }
            Middleware::FollowRedirects => {
                relay
                    .with_http_middleware((FollowRedirectLayer::new(), gate, ArcLayer::new()))
                    .serve(io)
                    .await
            }
        }
    };
    // Lets a test hold the relay future unpolled while its spawned egress tasks run on.
    let poll_gate = Arc::new(PollGate::default());
    let relay = tokio::spawn({
        let poll_gate = poll_gate.clone();
        let mut relay_work = Box::pin(relay_work);
        std::future::poll_fn(move |cx| {
            *poll_gate.waker.lock() = Some(cx.waker().clone());
            if poll_gate.paused.load(Ordering::Acquire) {
                return Poll::Pending;
            }
            relay_work.as_mut().poll(cx)
        })
    });

    let (client, client_conn) = h2_client::handshake(MockSocket::new(client_stream))
        .await
        .expect("client h2 handshake with relay");
    let client_conn = tokio::spawn(client_conn);

    Harness {
        client,
        client_conn,
        relay,
        origin: Some(origin_rx),
        arrived,
        release,
        _shutdown: token.drop_guard(),
        poll_gate,
    }
}

impl Harness {
    /// Origin side of the egress connection after the handshake.
    async fn origin(&mut self) -> OriginConn {
        self.origin
            .take()
            .expect("origin taken once")
            .await
            .expect("origin handshake")
    }

    async fn send(&self, req: Request<()>) -> h2_client::ResponseFuture {
        let mut client = self.client.clone().ready().await.expect("client ready");
        let (resp, _body) = client.send_request(req, true).expect("send request");
        resp
    }

    async fn send_post(&self, path: &str, body: &'static [u8]) -> h2_client::ResponseFuture {
        let req = Request::builder()
            .method("POST")
            .uri(format!("https://origin.example{path}"))
            .version(Version::HTTP_2)
            .body(())
            .unwrap();
        let mut client = self.client.clone().ready().await.expect("client ready");
        let (resp, mut body_tx) = client.send_request(req, false).expect("send request");
        body_tx
            .send_data(Bytes::from_static(body), true)
            .expect("send request body");
        resp
    }

    /// Ingress connection must end gracefully (GOAWAY), with no request
    /// ever failing in between.
    async fn assert_ingress_went_away(mut self) {
        let conn = timeout(Duration::from_secs(1), &mut self.client_conn)
            .await
            .expect("ingress h2 connection must be closed after the egress is gone")
            .expect("client conn task");
        conn.expect("ingress h2 connection must close gracefully");

        let err = self
            .client
            .clone()
            .ready()
            .await
            .expect_err("ingress must not accept new requests");
        assert!(err.is_go_away(), "expected GOAWAY, got: {err:?}");
        assert_eq!(err.reason(), Some(Reason::NO_ERROR));

        timeout(Duration::from_secs(1), self.relay)
            .await
            .expect("relay must finish")
            .expect("relay task")
            .expect("relay must end without error");
    }
}

fn get(path: &str, headers: &[&str]) -> Request<()> {
    let mut builder = Request::builder()
        .uri(format!("https://origin.example{path}"))
        .version(Version::HTTP_2);
    for name in headers {
        builder = builder.header(*name, "1");
    }
    builder.body(()).unwrap()
}

async fn next_stream(origin: &mut OriginConn) -> OriginStream {
    origin
        .accept()
        .await
        .expect("origin stream")
        .expect("origin accept")
}

fn respond_ok(mut respond: h2_server::SendResponse<Bytes>, body: &'static [u8]) {
    let resp = rama_http_types::Response::builder()
        .status(StatusCode::OK)
        .body(())
        .unwrap();
    let mut stream = respond.send_response(resp, false).expect("send response");
    stream
        .send_data(Bytes::from_static(body), true)
        .expect("send body");
}

async fn read_body(resp: h2_client::ResponseFuture) -> Result<Vec<u8>, h2::Error> {
    let resp = resp.await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        body.flow_control()
            .release_capacity(chunk.len())
            .expect("release flow control capacity");
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Drive an origin connection that is going away until it is done.
async fn drain_origin(origin: &mut OriginConn) {
    let drain = async {
        // errors repeat once the peer is gone
        if let Some(Ok((req, _))) = origin.accept().await {
            panic!("no stream expected after GOAWAY: {req:?}");
        }
    };
    timeout(Duration::from_secs(30), drain)
        .await
        .expect("origin connection must close after its GOAWAY");
}

/// Close the origin side of the egress connection.
async fn close_origin(mut origin: OriginConn, how: OriginClose) {
    match how {
        OriginClose::Eof => drop(origin),
        OriginClose::GoAway => {
            origin.graceful_shutdown();
            drain_origin(&mut origin).await;
        }
    }
}

/// The reported case: a preconnected (never used) h2 connection is closed
/// by the origin after ~5s idle; the user navigates at 6.5s.
async fn idle_preconnect_egress_close(mode: EgressMode, how: OriginClose) {
    let mut h = harness(mode).await;
    let mut origin = timeout(Duration::from_secs(1), h.origin())
        .await
        .expect("egress must handshake before the first request");

    tokio::select! {
        biased;
        accepted = origin.accept() => panic!("preconnect must be idle: {accepted:?}"),
        () = sleep(ORIGIN_IDLE_CLOSE) => (),
    }
    close_origin(origin, how).await;

    // user hits enter: by now the client must know this conn is gone,
    // so a browser opens a fresh connection instead of failing the page
    sleep(Duration::from_millis(1500)).await;
    assert!(
        h.client_conn.is_finished(),
        "ingress still open {:?} after the origin closed the egress ({how:?})",
        Duration::from_millis(1500),
    );
    h.assert_ingress_went_away().await;
}

#[tokio::test(start_paused = true)]
async fn idle_preconnect_egress_eof_goes_away_on_ingress() {
    idle_preconnect_egress_close(EgressMode::Eager, OriginClose::Eof).await;
}

#[tokio::test(start_paused = true)]
async fn idle_preconnect_egress_goaway_goes_away_on_ingress() {
    idle_preconnect_egress_close(EgressMode::Eager, OriginClose::GoAway).await;
}

#[tokio::test(start_paused = true)]
async fn client_preface_alone_starts_egress_and_propagates_idle_close() {
    for how in [OriginClose::Eof, OriginClose::GoAway] {
        idle_preconnect_egress_close(EgressMode::Inferred, how).await;
    }
}

/// The default relay follows the origin across both idle windows, even without ALPN.
async fn idle_used_egress_close(how: OriginClose) {
    let mut h = harness(EgressMode::Inferred).await;

    let mut origin = timeout(Duration::from_secs(1), h.origin()).await.unwrap();
    timeout(Duration::from_secs(240), origin.accept())
        .await
        .unwrap_err();
    assert!(!h.client_conn.is_finished());
    let resp = h.send(get("/first", &[])).await;
    let (_req, respond) = next_stream(&mut origin).await;
    respond_ok(respond, b"first");
    let (body, ()) = tokio::join!(read_body(resp), async {
        tokio::select! {
            biased;
            accepted = origin.accept() => panic!("unexpected stream: {accepted:?}"),
            () = sleep(Duration::from_millis(50)) => (),
        }
    });
    assert_eq!(body.expect("first response"), b"first");

    tokio::select! {
        biased;
        accepted = origin.accept() => panic!("egress must be idle: {accepted:?}"),
        () = sleep(Duration::from_secs(240)) => (),
    }
    assert!(!h.client_conn.is_finished());
    close_origin(origin, how).await;

    h.assert_ingress_went_away().await;
}

#[tokio::test(start_paused = true)]
async fn idle_used_inferred_egress_eof_goes_away_on_ingress() {
    idle_used_egress_close(OriginClose::Eof).await;
}

#[tokio::test(start_paused = true)]
async fn idle_used_inferred_egress_goaway_goes_away_on_ingress() {
    idle_used_egress_close(OriginClose::GoAway).await;
}

/// The request was already on the ingress connection when the origin
/// closed the egress: it never reached the origin, so it must be refused
/// (client retries on a new connection), not failed or cut off.
async fn request_racing_egress_close_is_refused(how: OriginClose, middleware: Middleware) {
    let mut h = harness_with(EgressMode::Eager, middleware).await;
    let origin = h.origin().await;

    let resp = h.send(get("/navigate", &[HOLD_HEADER])).await;
    h.arrived
        .wait_for(|arrived| *arrived)
        .await
        .expect("request reached relay middleware");

    close_origin(origin, how).await;
    h.release.send_replace(true);

    let err = timeout(Duration::from_secs(1), resp)
        .await
        .expect("request must complete")
        .expect_err("request on a dead egress cannot succeed");
    assert_eq!(
        err.reason(),
        Some(Reason::REFUSED_STREAM),
        "unsent request must be refused (retry safe), got: {err:?}"
    );

    h.assert_ingress_went_away().await;
}

#[tokio::test(start_paused = true)]
async fn request_racing_egress_eof_is_refused() {
    request_racing_egress_close_is_refused(OriginClose::Eof, Middleware::Propagate).await;
}

#[tokio::test(start_paused = true)]
async fn request_racing_egress_goaway_is_refused() {
    request_racing_egress_close_is_refused(OriginClose::GoAway, Middleware::Propagate).await;
}

/// The default relay middleware turns the egress error into a `502`
/// before the relay sees it; the request must still be refused.
#[tokio::test(start_paused = true)]
async fn request_racing_egress_eof_is_refused_with_default_middleware() {
    request_racing_egress_close_is_refused(OriginClose::Eof, Middleware::ConsumeErrors).await;
}

#[tokio::test(start_paused = true)]
async fn request_racing_egress_goaway_is_refused_with_default_middleware() {
    request_racing_egress_close_is_refused(OriginClose::GoAway, Middleware::ConsumeErrors).await;
}

/// Idle close as origins do it (e.g. GitHub): the origin's `GOAWAY` names
/// the last stream it processed, while the relay already sent more. Those
/// were never processed and must be refused, even a POST; the processed
/// one must not be.
async fn requests_above_egress_goaway_last_stream_are_refused(middleware: Middleware) {
    let mut h = harness_with(EgressMode::Eager, middleware).await;
    let mut origin = h.origin().await;

    let processed = h.send(get("/processed", &[])).await;
    let (_req, _respond) = next_stream(&mut origin).await;

    let unprocessed_get = h.send(get("/unprocessed", &[])).await;
    let unprocessed_post = h.send_post("/submit", b"a=1").await;
    // paused clock: elapses once the relay wrote both to the egress,
    // where the origin leaves them unread
    sleep(Duration::from_millis(10)).await;

    origin.abrupt_shutdown(Reason::NO_ERROR);
    drain_origin(&mut origin).await;
    drop(origin);

    for (method, resp) in [("GET", unprocessed_get), ("POST", unprocessed_post)] {
        let err = timeout(Duration::from_secs(1), resp)
            .await
            .expect("request must complete")
            .expect_err("request the origin did not process cannot succeed");
        assert_eq!(
            err.reason(),
            Some(Reason::REFUSED_STREAM),
            "unprocessed {method} must be refused (retry safe), got: {err:?}"
        );
    }

    let resp = timeout(Duration::from_secs(1), processed)
        .await
        .expect("request must complete")
        .expect("a processed request must get a response, not a retry safe reset");
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    h.assert_ingress_went_away().await;
}

#[tokio::test(start_paused = true)]
async fn requests_above_egress_goaway_last_stream_are_refused_propagated() {
    requests_above_egress_goaway_last_stream_are_refused(Middleware::Propagate).await;
}

#[tokio::test(start_paused = true)]
async fn requests_above_egress_goaway_last_stream_are_refused_with_default_middleware() {
    requests_above_egress_goaway_last_stream_are_refused(Middleware::ConsumeErrors).await;
}

/// An origin refusing one stream says nothing about its connection: the
/// refusal is passed on (retry safe) and both connections stay usable.
#[tokio::test(start_paused = true)]
async fn egress_refused_stream_is_refused_on_ingress() {
    let mut h = harness_with(EgressMode::Eager, Middleware::CustomError).await;
    let mut origin = h.origin().await;

    let refused = h.send_post("/submit", b"a=1").await;
    let (_req, mut respond) = next_stream(&mut origin).await;
    respond.send_reset(Reason::REFUSED_STREAM);
    let (refused, ()) = tokio::join!(refused, async {
        tokio::select! {
            biased;
            accepted = origin.accept() => panic!("unexpected stream: {accepted:?}"),
            () = sleep(Duration::from_millis(50)) => (),
        }
    });
    let err = refused.expect_err("origin refused the stream");
    assert_eq!(err.reason(), Some(Reason::REFUSED_STREAM), "got: {err:?}");

    let ok = h.send(get("/ok", &[])).await;
    let (_req, respond) = next_stream(&mut origin).await;
    respond_ok(respond, b"ok");
    let (body, ()) = tokio::join!(read_body(ok), async {
        tokio::select! {
            biased;
            accepted = origin.accept() => panic!("unexpected stream: {accepted:?}"),
            () = sleep(Duration::from_millis(50)) => (),
        }
    });
    assert_eq!(
        body.expect("connections must survive a refused stream"),
        b"ok"
    );
    assert!(!h.client_conn.is_finished());
}

/// A POST the origin processed must never be refused (a client would
/// replay it), even when a later middleware hop for it (here: the
/// redirected GET) raced the egress close and was never sent.
#[tokio::test(start_paused = true)]
async fn processed_request_is_not_refused_when_later_hop_is_unsent() {
    let mut h = harness_with(EgressMode::Eager, Middleware::FollowRedirects).await;
    let mut origin = h.origin().await;

    let post = Request::builder()
        .method("POST")
        .uri("https://origin.example/submit")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let resp = h.send(post).await;
    let (req, mut respond) = next_stream(&mut origin).await;
    assert_eq!(req.method(), "POST", "origin processes the POST");
    let see_other = rama_http_types::Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header("location", format!("https://origin.example{HOLD_PATH}"))
        .body(())
        .unwrap();
    respond
        .send_response(see_other, true)
        .expect("send redirect");

    // drive the origin to flush the redirect, until the redirected GET
    // is parked in the middleware; egress dies meanwhile
    tokio::select! {
        arrived = h.arrived.wait_for(|arrived| *arrived) => {
            arrived.expect("redirect hop reached relay middleware");
        }
        accepted = origin.accept() => panic!("redirect hop must be held: {accepted:?}"),
    }
    close_origin(origin, OriginClose::Eof).await;
    h.release.send_replace(true);

    let resp = timeout(Duration::from_secs(1), resp)
        .await
        .expect("request must complete")
        .expect("a processed request must get a response, not a retry safe reset");
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    h.assert_ingress_went_away().await;
}

/// Origin GOAWAY while a response is still streaming: that response must
/// complete in full, a new stream racing the GOAWAY is refused.
#[tokio::test(start_paused = true)]
async fn egress_goaway_does_not_truncate_in_flight_sibling() {
    let mut h = harness(EgressMode::Eager).await;
    let mut origin = h.origin().await;

    let download = h.send(get("/download", &[])).await;
    let (_req, mut respond) = next_stream(&mut origin).await;
    let mut body_tx = respond
        .send_response(
            rama_http_types::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .unwrap(),
            false,
        )
        .expect("send response head");
    body_tx
        .send_data(Bytes::from_static(b"part-1;"), false)
        .expect("send part 1");

    let racer = h.send(get("/racer", &[HOLD_HEADER])).await;
    let (download, racer, ()) = tokio::join!(read_body(download), racer, async {
        h.arrived
            .wait_for(|arrived| *arrived)
            .await
            .expect("racer reached relay middleware");

        origin.graceful_shutdown();
        let drive = drain_origin(&mut origin);
        let finish = async {
            h.release.send_replace(true);
            sleep(Duration::from_millis(100)).await;
            // fails when the relay dropped the stream, the client
            // side assertion below reports that
            drop(body_tx.send_data(Bytes::from_static(b"part-2"), true));
        };
        tokio::join!(drive, finish);
    });

    assert_eq!(
        download.expect("in-flight response must not be cut off"),
        b"part-1;part-2",
    );
    let err = racer.expect_err("racer cannot be served by a GOAWAY'd egress");
    assert_eq!(err.reason(), Some(Reason::REFUSED_STREAM), "got: {err:?}");

    h.assert_ingress_went_away().await;
}

/// A failure that is not the egress connection's (here: middleware) must
/// only fail that one stream.
#[tokio::test(start_paused = true)]
async fn request_failure_with_healthy_egress_keeps_ingress() {
    let mut h = harness(EgressMode::Eager).await;
    let mut origin = h.origin().await;

    let failed = h.send(get("/fail", &[FAIL_HEADER])).await;
    let resp = timeout(Duration::from_secs(1), failed)
        .await
        .expect("failed request completes")
        .expect("failed request gets a response");
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    let ok = h.send(get("/ok", &[])).await;
    let (_req, respond) = next_stream(&mut origin).await;
    respond_ok(respond, b"ok");
    let (body, ()) = tokio::join!(read_body(ok), async {
        tokio::select! {
            biased;
            accepted = origin.accept() => panic!("unexpected stream: {accepted:?}"),
            () = sleep(Duration::from_millis(50)) => (),
        }
    });
    assert_eq!(
        body.expect("ingress must survive a request scoped failure"),
        b"ok"
    );
    assert!(!h.client_conn.is_finished());
}

/// Egress gone while a request is stuck on the ingress: the ingress drains, and the relay
/// grace bounds how long that drain may take.
async fn stuck_request_on_a_draining_ingress(grace: Option<Duration>) -> Option<Duration> {
    let mut h = harness_with_grace(EgressMode::Eager, Middleware::Propagate, grace).await;
    let origin = h.origin().await;
    let held = h.send(get(HOLD_PATH, &[])).await;
    h.arrived
        .wait_for(|arrived| *arrived)
        .await
        .expect("the request reaches the gate");

    let gone = tokio::time::Instant::now();
    close_origin(origin, OriginClose::Eof).await;
    let ended = timeout(Duration::from_secs(30), &mut h.relay).await.ok()?;
    ended
        .expect("relay task")
        .expect("a relay cut by its grace ends without error");
    let _cut = held.await.expect_err("the stuck request is cut");
    Some(gone.elapsed())
}

#[tokio::test(start_paused = true)]
async fn relay_grace_cuts_a_stuck_draining_ingress() {
    let took = stuck_request_on_a_draining_ingress(Some(Duration::from_secs(2)))
        .await
        .expect("the relay ends within its grace");
    assert!(
        (Duration::from_secs(2)..Duration::from_millis(2100)).contains(&took),
        "{took:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn without_relay_grace_a_stuck_draining_ingress_is_waited_for() {
    assert!(stuck_request_on_a_draining_ingress(None).await.is_none());
}

/// A `GOAWAY` only stops new requests: the relay grace starts once the egress transport
/// ended, so a response still streaming after it is delivered whole, also once a sibling
/// request was refused and its dispatch ended.
#[tokio::test(start_paused = true)]
async fn relay_grace_does_not_start_at_an_egress_goaway() {
    let mut h = harness_with_grace(
        EgressMode::Eager,
        Middleware::Propagate,
        Some(Duration::from_secs(2)),
    )
    .await;
    let mut origin = h.origin().await;

    let download = h.send(get("/download", &[])).await;
    let (_req, mut respond) = next_stream(&mut origin).await;
    let mut body_tx = respond
        .send_response(
            rama_http_types::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .unwrap(),
            false,
        )
        .expect("send response head");
    body_tx
        .send_data(Bytes::from_static(b"part-1;"), false)
        .expect("send part 1");

    let racer = h.send(get("/racer", &[HOLD_HEADER])).await;
    let (download, racer, ()) = tokio::join!(read_body(download), racer, async {
        h.arrived
            .wait_for(|arrived| *arrived)
            .await
            .expect("racer reached relay middleware");

        origin.graceful_shutdown();
        let drive = drain_origin(&mut origin);
        let finish = async {
            h.release.send_replace(true);
            sleep(Duration::from_secs(5)).await;
            // fails when the relay dropped the stream, the client
            // side assertion below reports that
            drop(body_tx.send_data(Bytes::from_static(b"part-2"), true));
        };
        tokio::join!(drive, finish);
    });

    assert_eq!(
        download.expect("a response streaming past the grace after a GOAWAY is not cut"),
        b"part-1;part-2",
    );
    let err = racer.expect_err("racer cannot be served by a GOAWAY'd egress");
    assert_eq!(err.reason(), Some(Reason::REFUSED_STREAM), "got: {err:?}");

    h.assert_ingress_went_away().await;
}

/// A preface-detected h2 egress gets the same budget once its transport ends.
#[tokio::test(start_paused = true)]
async fn an_inferred_h2_egress_end_starts_the_relay_grace() {
    let mut h = harness_with_grace(
        EgressMode::Inferred,
        Middleware::Propagate,
        Some(Duration::from_secs(2)),
    )
    .await;
    let first = h.send(get("/first", &[])).await;
    let mut origin = h.origin().await;
    let (_req, respond) = next_stream(&mut origin).await;
    respond_ok(respond, b"first");
    let (body, ()) = tokio::join!(read_body(first), async {
        tokio::select! {
            biased;
            accepted = origin.accept() => panic!("unexpected stream: {accepted:?}"),
            () = sleep(Duration::from_millis(50)) => (),
        }
    });
    assert_eq!(body.unwrap(), b"first");
    let _held = h.send(get(HOLD_PATH, &[])).await;
    h.arrived.wait_for(|arrived| *arrived).await.unwrap();
    close_origin(origin, OriginClose::Eof).await;
    timeout(Duration::from_secs(3), &mut h.relay)
        .await
        .expect("the 2s grace applies to a preface-detected h2 egress")
        .expect("relay task")
        .expect("a relay cut by its grace ends without error");
}

/// The grace counts from the end of the egress transport, not from when the relay next looks.
#[tokio::test(start_paused = true)]
async fn the_relay_grace_counts_from_the_egress_end_not_the_next_poll() {
    let mut h = harness_with_grace(
        EgressMode::Eager,
        Middleware::Propagate,
        Some(Duration::from_secs(2)),
    )
    .await;
    let origin = h.origin().await;
    let _held = h.send(get(HOLD_PATH, &[])).await;
    h.arrived.wait_for(|arrived| *arrived).await.unwrap();
    h.poll_gate.paused.store(true, Ordering::Release);
    close_origin(origin, OriginClose::Eof).await;
    let closed_at = tokio::time::Instant::now();
    // The egress transport task runs on while the relay future stays unpolled.
    sleep(Duration::from_secs(5)).await;
    h.poll_gate.resume();
    timeout(Duration::from_secs(3), &mut h.relay)
        .await
        .expect("relay ends")
        .expect("relay task")
        .expect("a relay cut by its grace ends without error");
    let elapsed = closed_at.elapsed();
    assert!(
        elapsed <= Duration::from_millis(5100),
        "an elapsed budget restarted at the next poll: {elapsed:?}"
    );
}

/// A parent limit earlier than the relay grace still cuts the relay.
#[tokio::test(start_paused = true)]
async fn an_earlier_parent_abort_cuts_before_the_relay_grace() {
    let parent = Scope::new();
    let mut h = harness_in_scope(
        EgressMode::Eager,
        Middleware::Propagate,
        Some(Duration::from_secs(10)),
        Some(parent.clone()),
    )
    .await;
    let origin = h.origin().await;
    let held = h.send(get(HOLD_PATH, &[])).await;
    h.arrived
        .wait_for(|arrived| *arrived)
        .await
        .expect("the request reaches the gate");

    let gone = tokio::time::Instant::now();
    close_origin(origin, OriginClose::Eof).await;
    sleep(Duration::from_secs(1)).await;
    parent.abort(Cause::Owner);
    timeout(Duration::from_secs(30), &mut h.relay)
        .await
        .expect("the parent abort ends the relay")
        .expect("relay task")
        .expect("an aborted relay ends without error");
    let _cut = held.await.expect_err("the stuck request is cut");
    assert!(
        gone.elapsed() < Duration::from_secs(2),
        "{:?}",
        gone.elapsed()
    );
}
