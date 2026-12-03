use parking_lot::Mutex;
use rama_core::{
    ServiceInput,
    bytes::Bytes,
    graceful::{Cause, Scope},
    rt::spawn,
};
use std::{
    collections::VecDeque,
    future::Future as _,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncWriteExt as _, DuplexStream, ReadBuf},
    task::JoinHandle,
};

#[tokio::test(start_paused = true)]
async fn default_deadlines_release_idle_and_half_closed_relays() {
    for half_close in [false, true] {
        let (left, mut client) = socket(&Native::default());
        let (right, _origin) = socket(&Native::default());
        let aborted = Arc::new(AtomicUsize::new(0));
        for io in [&left, &right] {
            let aborted = aborted.clone();
            io.extensions().insert(AbortIo::new(move || {
                aborted.fetch_add(1, Ordering::SeqCst);
            }));
        }
        if half_close {
            client.shutdown().await.unwrap();
        }
        let start = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(121),
            HttpDatagramRelay::default().serve(Bridge::io(left, right)),
        )
        .await
        .expect("the default relay must have its own deadline");
        assert!(
            matches!(result, Err(SessionError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
        );
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(if half_close { 5 } else { 120 })
        );
        assert_eq!(aborted.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn applications_can_disable_both_relay_deadlines() {
    let (left, mut client) = socket(&Native::default());
    let (right, _origin) = socket(&Native::default());
    client.shutdown().await.unwrap();
    let relay = HttpDatagramRelay::default()
        .without_idle_timeout()
        .without_close_timeout();
    let mut forwarding = std::pin::pin!(relay.serve(Bridge::io(left, right)));
    assert!(rama_core::futures::poll!(forwarding.as_mut()).is_pending());
    tokio::time::advance(Duration::from_hours(1)).await;
    assert!(rama_core::futures::poll!(forwarding.as_mut()).is_pending());
}

#[tokio::test(start_paused = true)]
async fn idle_and_half_closed_relays_release_both_streams() {
    for half_close in [false, true] {
        let (left, mut client) = socket(&Native::default());
        let (right, _origin) = socket(&Native::default());
        if half_close {
            client.shutdown().await.unwrap();
        }
        let start = tokio::time::Instant::now();
        let result = HttpDatagramRelay::default()
            .with_idle_timeout(Duration::from_secs(20))
            .with_close_timeout(Duration::from_secs(2))
            .serve(Bridge::io(left, right))
            .await;
        assert!(
            matches!(result, Err(SessionError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
        );
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(if half_close { 2 } else { 20 })
        );
    }
}

#[tokio::test(start_paused = true)]
async fn forwarding_in_either_direction_extends_the_shared_idle_deadline() {
    let (left, client) = socket(&Native::default());
    let (right, origin) = socket(&Native::default());
    let relay = spawn(async move {
        HttpDatagramRelay::default()
            .with_idle_timeout(Duration::from_secs(10))
            .serve(Bridge::io(left, right))
            .await
    });
    let mut client = HttpDatagramSession::new(client);
    let mut origin = HttpDatagramSession::new(origin);
    for index in 0..4 {
        tokio::time::sleep(Duration::from_secs(8)).await;
        let (send, receive) = if index % 2 == 0 {
            (&mut client, &mut origin)
        } else {
            (&mut origin, &mut client)
        };
        send.send_datagram(Bytes::from_static(b"alive"))
            .await
            .unwrap();
        assert!(receive.recv().await.unwrap().is_some());
        assert!(!relay.is_finished());
    }
    tokio::time::sleep(Duration::from_secs(11)).await;
    relay.await.unwrap().unwrap_err();
}

#[tokio::test]
async fn the_hard_phase_ends_a_live_tunnel_and_the_graceful_one_does_not() {
    let scope = rama_core::graceful::Scope::new();
    let weak_scope = scope.clone_weak();
    let (left, _client) = socket(&Native::default());
    let (right, _origin) = socket(&Native::default());
    let relay = spawn(async move {
        HttpDatagramRelay::default()
            .with_scope(weak_scope)
            .serve(Bridge::io(left, right))
            .await
    });
    scope.cancel(rama_core::graceful::Cause::Owner);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !relay.is_finished(),
        "a datagram tunnel cannot drain: it keeps relaying"
    );
    scope.abort(rama_core::graceful::Cause::Owner);
    assert!(
        matches!(relay.await.unwrap(), Err(SessionError::Io(error)) if error.kind() == std::io::ErrorKind::Interrupted)
    );
}

/// Reads and writes pass through; its peer never lets a close end.
struct HeldClose(DuplexStream);

impl AsyncRead for HeldClose {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for HeldClose {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

/// A relay without an idle bound whose client ended, so it closes toward a peer that holds
/// the close.
async fn held_close(
    relay: HttpDatagramRelay,
) -> (
    JoinHandle<Result<DatagramRelayOutcome, SessionError>>,
    [DuplexStream; 2],
) {
    let (left, mut client) = tokio::io::duplex(64);
    let (right, origin) = tokio::io::duplex(64);
    let relay = relay.without_idle_timeout();
    let io = Bridge::io(ServiceInput::new(left), ServiceInput::new(HeldClose(right)));
    client.shutdown().await.unwrap();
    let relay = spawn(async move { relay.serve(io).await });
    (relay, [client, origin])
}

#[tokio::test(start_paused = true)]
async fn a_peer_holding_the_close_is_released_at_the_close_timeout() {
    let timeout = Duration::from_secs(30);
    let start = tokio::time::Instant::now();
    let (relay, _peers) =
        held_close(HttpDatagramRelay::default().with_close_timeout(timeout)).await;
    let result = relay.await.unwrap();
    assert_eq!(start.elapsed(), timeout);
    assert!(
        matches!(result, Err(SessionError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
    );
}

#[tokio::test(start_paused = true)]
async fn the_hard_phase_releases_a_held_close_before_its_timeout() {
    let scope = Scope::new();
    let (relay, _peers) = held_close(
        HttpDatagramRelay::default()
            .with_close_timeout(Duration::from_hours(1))
            .with_scope(&scope),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!relay.is_finished(), "the close has its timeout");
    let start = tokio::time::Instant::now();
    scope.abort(Cause::Owner);
    let result = relay.await.unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(
        matches!(result, Err(SessionError::Io(error)) if error.kind() == io::ErrorKind::Interrupted)
    );
}

#[tokio::test(start_paused = true)]
async fn a_closing_relay_holds_its_scope() {
    let scope = Scope::new();
    let (relay, _peers) = held_close(
        HttpDatagramRelay::default()
            .with_close_timeout(Duration::from_secs(30))
            .with_scope(&scope),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let start = tokio::time::Instant::now();
    scope.cancel(Cause::Owner);
    scope.join().await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(25));
    relay.await.unwrap().unwrap_err();
}

use super::*;
use crate::datagram::{
    NativeDatagramChannel, NativeDatagrams, NativeRecvError, NativeSendPolicy, NativeSendReady,
    capsule::encode_capsule,
};

#[derive(Default)]
struct NativeState {
    maximum: Option<usize>,
    send_closed: bool,
    received: VecDeque<Bytes>,
    sent: Vec<Bytes>,
    waker: Option<Waker>,
}

#[derive(Clone, Default)]
struct Native(Arc<Mutex<NativeState>>);

impl Native {
    fn push(&self, bytes: &'static [u8]) {
        let waker = {
            let mut state = self.0.lock();
            state.received.push_back(Bytes::from_static(bytes));
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl NativeDatagramChannel for Native {
    fn send_ready(&self) -> NativeSendReady {
        NativeSendReady::now()
    }

    fn max_payload_size(&self) -> Option<usize> {
        self.0.lock().maximum
    }
    fn send(&self, payload: Bytes, _: NativeSendPolicy) -> Result<(), NativeSendError> {
        let mut state = self.0.lock();
        if state.send_closed {
            return Err(NativeSendError::Closed);
        }
        state.sent.push(payload);
        Ok(())
    }
    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, NativeRecvError>> {
        let mut state = self.0.lock();
        if let Some(bytes) = state.received.pop_front() {
            return Poll::Ready(Ok(Some(bytes)));
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }
    fn dropped(&self) -> u64 {
        0
    }
    fn release_recv(&self) {
        self.0.lock().received.clear();
    }
}

fn socket(native: &Native) -> (ServiceInput<DuplexStream>, ServiceInput<DuplexStream>) {
    let (relay, peer) = tokio::io::duplex(64);
    let relay = ServiceInput::new(relay);
    relay
        .extensions()
        .insert(NativeDatagrams::new(native.clone()));
    (relay, ServiceInput::new(peer))
}

#[tokio::test]
async fn relay_keeps_capsule_datagrams_reliable_with_native_egress() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let ingress = Native::default();
        let egress = Native::default();
        egress.0.lock().maximum = Some(64);
        let (left, client) = socket(&ingress);
        let (right, origin) = socket(&egress);
        let relay = spawn(async move {
            HttpDatagramRelay::default()
                .serve(Bridge::io(left, right))
                .await
        });
        let mut client = HttpDatagramSession::new(client);
        let mut origin = HttpDatagramSession::new(origin);
        client
            .send_capsule(CapsuleType::DATAGRAM, Bytes::from_static(b"reliable"))
            .await
            .unwrap();
        assert_eq!(
            origin.recv().await.unwrap(),
            Some(SessionEvent::Datagram {
                payload: Bytes::from_static(b"reliable"),
                transport: DatagramTransport::Capsule,
            })
        );
        assert!(egress.0.lock().sent.is_empty());
        client.close().await.unwrap();
        assert_eq!(origin.recv().await.unwrap(), None);
        origin
            .send_capsule(CapsuleType::DATAGRAM, Bytes::from_static(b"after FIN"))
            .await
            .unwrap();
        assert_eq!(
            client.recv().await.unwrap(),
            Some(SessionEvent::Datagram {
                payload: Bytes::from_static(b"after FIN"),
                transport: DatagramTransport::Capsule,
            })
        );
        origin.close().await.unwrap();
        let outcome = relay.await.unwrap().unwrap();
        assert_eq!(outcome.ingress_to_egress.datagrams, 1);
        assert_eq!(outcome.egress_to_ingress.datagrams, 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn prefer_native_moves_capsule_datagrams_to_native_in_both_directions() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let ingress = Native::default();
        let egress = Native::default();
        ingress.0.lock().maximum = Some(8);
        egress.0.lock().maximum = Some(8);
        let (left, client) = socket(&ingress);
        let (right, origin) = socket(&egress);
        let relay = spawn(async move {
            HttpDatagramRelay::default()
                .with_prefer_native(true)
                .serve(Bridge::io(left, right))
                .await
        });
        let mut client = HttpDatagramSession::new(client);
        let mut origin = HttpDatagramSession::new(origin);
        for payload in [&b"native"[..], b"too large for egress"] {
            client
                .send_capsule(CapsuleType::DATAGRAM, Bytes::copy_from_slice(payload))
                .await
                .unwrap();
        }
        client.close().await.unwrap();
        assert_eq!(origin.recv().await.unwrap(), None);
        origin
            .send_capsule(CapsuleType::DATAGRAM, Bytes::from_static(b"reply"))
            .await
            .unwrap();
        origin.close().await.unwrap();
        let outcome = relay.await.unwrap().unwrap();
        assert_eq!(outcome.ingress_to_egress.datagrams, 1);
        assert_eq!(outcome.ingress_to_egress.dropped, 1);
        assert_eq!(outcome.egress_to_ingress.datagrams, 1);
        assert_eq!(
            egress.0.lock().sent.as_slice(),
            &[Bytes::from_static(b"native")]
        );
        assert_eq!(
            ingress.0.lock().sent.as_slice(),
            &[Bytes::from_static(b"reply")]
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn prefer_native_keeps_capsules_without_native_egress() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let egress = Native::default();
        let (left, client) = socket(&Native::default());
        let (right, origin) = socket(&egress);
        let relay = spawn(async move {
            HttpDatagramRelay::default()
                .with_prefer_native(true)
                .serve(Bridge::io(left, right))
                .await
        });
        let mut client = HttpDatagramSession::new(client);
        let mut origin = HttpDatagramSession::new(origin);
        client
            .send_capsule(CapsuleType::DATAGRAM, Bytes::from_static(b"capsule"))
            .await
            .unwrap();
        assert_eq!(
            origin.recv().await.unwrap(),
            Some(SessionEvent::Datagram {
                payload: Bytes::from_static(b"capsule"),
                transport: DatagramTransport::Capsule,
            })
        );
        client.close().await.unwrap();
        assert_eq!(origin.recv().await.unwrap(), None);
        origin.close().await.unwrap();
        let outcome = relay.await.unwrap().unwrap();
        assert_eq!(outcome.ingress_to_egress.datagrams, 1);
        assert!(egress.0.lock().sent.is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn relay_finishes_unknown_capsule_before_native_fallback() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let ingress = Native::default();
        let (left, mut client) = socket(&ingress);
        let (right, origin) = socket(&Native::default());
        let mut relay = Box::pin(async move { HttpDatagramRelay::default().serve(Bridge::io(left, right)).await });
        let mut config = SessionConfig::default();
        config.capsules.unknown = UnknownCapsules::Forward;
        let mut origin = HttpDatagramSession::with_config(origin, config);
        let ty = CapsuleType::new(0x4242).unwrap();
        let wire = encode_capsule(ty, b"opaque value").unwrap();
        let header_len = wire.len() - b"opaque value".len();
        client.write_all(&wire[..header_len]).await.unwrap();
        assert!(std::future::poll_fn(|cx| Poll::Ready(relay.as_mut().poll(cx))).await.is_pending());
        assert!(matches!(origin.recv().await.unwrap(), Some(SessionEvent::UnknownCapsule(header)) if header.ty == ty));
        ingress.push(b"native fallback");
        assert!(std::future::poll_fn(|cx| Poll::Ready(relay.as_mut().poll(cx))).await.is_pending(), "native fallback must wait for the capsule boundary");
        let relay = spawn(relay);
        client.write_all(b"opaque value").await.unwrap();
        let mut opaque = Vec::new();
        while opaque.len() < b"opaque value".len() {
            let Some(SessionEvent::UnknownCapsuleData(chunk)) = origin.recv().await.unwrap() else { panic!("capsule value was interleaved") };
            opaque.extend_from_slice(&chunk);
        }
        assert_eq!(opaque, b"opaque value");
        assert_eq!(origin.recv().await.unwrap(), Some(SessionEvent::Datagram {
            payload: Bytes::from_static(b"native fallback"), transport: DatagramTransport::Capsule,
        }));
        client.shutdown().await.unwrap();
        origin.close().await.unwrap();
        let outcome = relay.await.unwrap().unwrap();
        assert_eq!(outcome.ingress_to_egress.capsules, 1);
        assert_eq!(outcome.ingress_to_egress.datagrams, 1);
    }).await.unwrap();
}

#[tokio::test]
async fn relay_drops_oversize_native_without_reliable_fallback() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let ingress = Native::default();
        let egress = Native::default();
        egress.0.lock().maximum = Some(2);
        let (left, mut client) = socket(&ingress);
        let (right, origin) = socket(&egress);
        ingress.push(b"too large");
        let relay = spawn(async move {
            HttpDatagramRelay::default()
                .serve(Bridge::io(left, right))
                .await
        });
        let mut origin = HttpDatagramSession::new(origin);
        client.shutdown().await.unwrap();
        assert_eq!(origin.recv().await.unwrap(), None);
        origin.close().await.unwrap();
        let outcome = relay.await.unwrap().unwrap();
        assert_eq!(outcome.ingress_to_egress.dropped, 1);
        assert_eq!(outcome.ingress_to_egress.datagrams, 0);
        assert!(egress.0.lock().sent.is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn discarded_native_datagrams_do_not_extend_the_idle_deadline() {
    let ingress = Native::default();
    let egress = Native::default();
    egress.0.lock().maximum = Some(2);
    let (left, _client) = socket(&ingress);
    let (right, _origin) = socket(&egress);
    let relay = spawn(async move {
        HttpDatagramRelay::default()
            .with_idle_timeout(Duration::from_secs(10))
            .serve(Bridge::io(left, right))
            .await
    });
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(3)).await;
        ingress.push(b"too large");
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert!(
        relay.is_finished(),
        "discarded datagrams extended the idle deadline"
    );
    assert!(
        matches!(relay.await.unwrap(), Err(SessionError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
    );
    assert!(egress.0.lock().sent.is_empty());
}

#[test]
fn relay_cancellation_before_poll_aborts_both_owned_streams() {
    let aborted = Arc::new(AtomicUsize::new(0));
    let (left, _left_peer) = socket(&Native::default());
    let (right, _right_peer) = socket(&Native::default());
    for io in [&left, &right] {
        let aborted = aborted.clone();
        io.extensions().insert(AbortIo::new(move || {
            aborted.fetch_add(1, Ordering::SeqCst);
        }));
    }
    let relay = HttpDatagramRelay::default();
    drop(relay.serve(Bridge::io(left, right)));
    assert_eq!(aborted.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn a_closed_native_destination_does_not_cancel_received_payloads() {
    for filed_first in [false, true] {
        let left_native = Native::default();
        let right_native = Native::default();
        left_native.0.lock().maximum = Some(128);
        left_native.0.lock().send_closed = true;
        right_native.0.lock().maximum = Some(128);
        let (left, mut client) = socket(&left_native);
        let (right, _origin) = socket(&right_native);
        right_native.push(b"reply to closed destination");
        if filed_first {
            left_native.push(b"last inbound");
        }
        let relay = HttpDatagramRelay::default();
        let mut forwarding = std::pin::pin!(relay.serve(Bridge::io(left, right)));
        assert!(rama_core::futures::poll!(forwarding.as_mut()).is_pending());
        if !filed_first {
            left_native.push(b"last inbound");
        }
        client.shutdown().await.unwrap();
        let result = forwarding.await.unwrap();
        assert_eq!(result.ingress_to_egress.datagrams, 1);
        assert_eq!(
            right_native.0.lock().sent.as_slice(),
            &[Bytes::from_static(b"last inbound")]
        );
    }
}

/// Spawn a relay with `idle_timeout` and return it with sessions on its client and origin.
fn idle_relay(
    idle_timeout: Duration,
) -> (
    JoinHandle<Result<DatagramRelayOutcome, SessionError>>,
    HttpDatagramSession<ServiceInput<DuplexStream>>,
    HttpDatagramSession<ServiceInput<DuplexStream>>,
) {
    let (left, client) = socket(&Native::default());
    let (right, origin) = socket(&Native::default());
    let relay = spawn(async move {
        HttpDatagramRelay::default()
            .with_idle_timeout(idle_timeout)
            .serve(Bridge::io(left, right))
            .await
    });
    (
        relay,
        HttpDatagramSession::new(client),
        HttpDatagramSession::new(origin),
    )
}

#[tokio::test(start_paused = true)]
async fn forwarding_just_before_the_idle_deadline_postpones_it() {
    let timeout = Duration::from_secs(10);
    let (relay, mut client, mut origin) = idle_relay(timeout);
    tokio::time::sleep(Duration::from_millis(9_999)).await;
    let forwarded = tokio::time::Instant::now();
    client
        .send_datagram(Bytes::from_static(b"alive"))
        .await
        .unwrap();
    assert!(origin.recv().await.unwrap().is_some());
    let result = relay.await.unwrap();
    assert!(
        matches!(result, Err(SessionError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
    );
    assert_eq!(forwarded.elapsed(), timeout);
}

#[tokio::test(start_paused = true)]
async fn the_idle_deadline_follows_the_last_forwarded_datagram_closely() {
    let timeout = Duration::from_millis(50);
    let (relay, mut client, mut origin) = idle_relay(timeout);
    let mut forwarded = tokio::time::Instant::now();
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        forwarded = tokio::time::Instant::now();
        client
            .send_datagram(Bytes::from_static(b"alive"))
            .await
            .unwrap();
        assert!(origin.recv().await.unwrap().is_some());
    }
    relay.await.unwrap().unwrap_err();
    let idle = forwarded.elapsed();
    assert!(idle >= timeout, "expired early: {idle:?}");
    assert!(
        idle < timeout + Duration::from_millis(100),
        "expired late: {idle:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_huge_idle_timeout_neither_panics_nor_expires() {
    let (relay, mut client, mut origin) = idle_relay(Duration::MAX);
    client
        .send_datagram(Bytes::from_static(b"alive"))
        .await
        .unwrap();
    assert!(origin.recv().await.unwrap().is_some());
    tokio::time::sleep(Duration::from_hours(24 * 365)).await;
    assert!(!relay.is_finished());
}

#[tokio::test]
async fn custom_source_must_finish_each_streamed_capsule() {
    struct Script(VecDeque<SessionEvent>);
    impl<T: Send> DatagramRelaySource<T> for Script {
        async fn next_event(
            &mut self,
            _: &mut DatagramRelayReader<'_, T>,
            in_capsule: bool,
        ) -> Result<Option<SessionEvent>, SessionError> {
            let next = self.0.pop_front();
            assert_eq!(
                in_capsule,
                !matches!(next, Some(SessionEvent::UnknownCapsule(_)))
            );
            Ok(next)
        }
    }
    for inject_datagram in [false, true] {
        let header =
            rama_http_types::proto::capsule::CapsuleHeader::new(CapsuleType::new(0x23).unwrap(), 1)
                .unwrap();
        let mut events = VecDeque::from([SessionEvent::UnknownCapsule(header)]);
        if inject_datagram {
            events.push_back(SessionEvent::Datagram {
                payload: Bytes::new(),
                transport: DatagramTransport::Native,
            });
        }
        let (left, _client) = socket(&Native::default());
        let (right, _proxy) = socket(&Native::default());
        let error = HttpDatagramRelay::default()
            .serve_with_sources(Bridge::io(left, right), Script(events), Carrier)
            .await
            .unwrap_err();
        if inject_datagram {
            assert!(matches!(error, SessionError::CapsuleInProgress));
        } else {
            assert!(matches!(error, SessionError::CapsuleLengthMismatch));
        }
    }
}
