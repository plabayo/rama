//! TCP-specific tests: bridge byte delivery, demand callback wiring,
//! cancel/close-status semantics, idle timeout backstop, and per-flow
//! shutdown observation.

use super::common::*;
use crate::tproxy::engine::*;
use crate::tproxy::{TransparentProxyFlowMeta, TransparentProxyFlowProtocol};
use parking_lot::Mutex;
use rama_core::{
    extensions::{Extensions, ExtensionsRef},
    graceful::WeakScope,
    io::{AbortIo, Bridge, BridgeIo},
    service::{Service, service_fn},
};
use rama_net::{address::HostWithPort, proxy::IoForwardService};
use std::{
    convert::Infallible,
    io::{self, ErrorKind},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

#[test]
fn tcp_bridge_delivers_server_bytes() {
    let got = Arc::new(Mutex::new(Vec::<u8>::new()));
    let got_clone = got.clone();
    let (notify_tx, notify_rx) = std::sync::mpsc::channel::<()>();

    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                    let Bridge {
                        mut ingress,
                        egress: _egress,
                    } = bridge;
                    _ = ingress.write_all(b"pong").await;
                    Ok(())
                },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);

    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
            .with_remote_endpoint(HostWithPort::example_domain_with_port(80)),
        move |bytes| {
            let mut lock = got_clone.lock();
            lock.extend_from_slice(bytes);
            _ = notify_tx.send(());
            TcpDeliverStatus::Accepted
        },
        || {},
        || {},
    ) else {
        panic!("expected intercept session");
    };

    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});
    _ = session.on_client_bytes(b"ping");

    _ = notify_rx.recv_timeout(Duration::from_secs(1));
    engine.stop(0);

    assert_eq!(got.lock().as_slice(), b"pong");
}

#[test]
fn tcp_bridge_bounds_each_server_callback_to_exported_write_pump_cap() {
    const CONFIGURED_CAP: usize = rama_utils::octets::kib(256);
    const PAYLOAD_LEN: usize = CONFIGURED_CAP * 2 + 13;

    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                    let Bridge {
                        mut ingress,
                        egress: _egress,
                    } = bridge;
                    ingress.write_all(&vec![0xA5; PAYLOAD_LEN]).await.unwrap();
                    Ok(())
                },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    // Make the legacy bridge-size knob larger than the exported pump cap so
    // this test proves the authoritative config value is the limiting side of
    // the production `min(flow_buffer_size, pump_cap)` plumbing.
    let engine = build_engine_with_tcp_flow_buffer_size(handler, CONFIGURED_CAP * 4);
    assert_eq!(
        engine
            .transparent_proxy_config()
            .tcp_write_pump_max_pending_bytes(),
        CONFIGURED_CAP
    );

    let callback_sizes = Arc::new(Mutex::new(Vec::new()));
    let sizes_for_callback = callback_sizes.clone();
    let (closed_tx, closed_rx) = std::sync::mpsc::channel::<()>();
    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
            .with_remote_endpoint(HostWithPort::example_domain_with_port(80)),
        move |bytes| {
            sizes_for_callback.lock().push(bytes.len());
            TcpDeliverStatus::Accepted
        },
        || {},
        move || {
            _ = closed_tx.send(());
        },
    ) else {
        panic!("expected intercept session");
    };

    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});
    closed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("service completed and fired close callback");

    assert_eq!(
        &*callback_sizes.lock(),
        &[CONFIGURED_CAP, CONFIGURED_CAP, 13],
        "every Rust→Swift callback must be bounded and write_all must deliver the remainder"
    );
    engine.stop(0);
}

#[test]
fn tcp_cancel_many_idle_sessions_suppresses_callbacks_and_stops_fast() {
    let closed_count = Arc::new(AtomicUsize::new(0));
    let bytes_count = Arc::new(AtomicUsize::new(0));

    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |_: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move { Ok(()) },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);

    let mut sessions = Vec::new();
    for _ in 0..512 {
        let closed_count = closed_count.clone();
        let bytes_count = bytes_count.clone();
        let SessionFlowAction::Intercept(session) = engine.new_tcp_session(
            TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
                .with_remote_endpoint(HostWithPort::example_domain_with_port(443)),
            move |_bytes| {
                bytes_count.fetch_add(1, Ordering::Relaxed);
                TcpDeliverStatus::Accepted
            },
            || {},
            move || {
                closed_count.fetch_add(1, Ordering::Relaxed);
            },
        ) else {
            panic!("expected intercept session");
        };
        sessions.push(session);
    }

    for session in &mut sessions {
        session.cancel();
    }

    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(bytes_count.load(Ordering::Relaxed), 0);
    // None of these sessions were activated, so no ingress bridge
    // task ever started — `on_server_closed` is wired from
    // `run_tcp_bridge`, which only runs after `activate()`. The
    // activated-session contract is pinned by
    // `tcp_cancel_after_activate_suppresses_close_callback_to_prevent_uaf`.
    assert_eq!(closed_count.load(Ordering::Relaxed), 0);

    let start = Instant::now();
    engine.stop(0);
    assert!(start.elapsed() < Duration::from_secs(1));
}

/// `cancel()` on an activated session must NOT fire `on_server_closed`.
/// The mutex-gated `guarded_closed_sink` is the load-bearing piece
/// that keeps the bridge from dispatching into a Swift FFI thunk
/// after `_session_free` released the Swift `CallbackBox` — the
/// thunk reconstructs the box from the raw pointer with
/// `Unmanaged.fromOpaque(...).takeUnretainedValue()` BEFORE the
/// closure body runs, so any `[weak …]` self-protection in the
/// closure body is too late. Routing the close signal around the
/// gate is a UAF.
#[test]
fn tcp_cancel_after_activate_suppresses_close_callback_to_prevent_uaf() {
    let closed_count = Arc::new(AtomicUsize::new(0));
    let bytes_count = Arc::new(AtomicUsize::new(0));

    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                    let Bridge {
                        mut ingress,
                        egress: _egress,
                    } = bridge;
                    // Write enough to put the bridge into a steady
                    // state then yield indefinitely so cancel races
                    // against an actively-pumping bridge.
                    _ = ingress.write_all(b"first-chunk").await;
                    std::future::pending::<()>().await;
                    Ok(())
                },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);

    let closed_count_cb = closed_count.clone();
    let bytes_count_cb = bytes_count.clone();
    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
            .with_remote_endpoint(HostWithPort::example_domain_with_port(443)),
        move |_bytes| {
            bytes_count_cb.fetch_add(1, Ordering::Relaxed);
            TcpDeliverStatus::Accepted
        },
        || {},
        move || {
            closed_count_cb.fetch_add(1, Ordering::Relaxed);
        },
    ) else {
        panic!("expected intercept session");
    };
    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});

    // Wait until at least one chunk has been delivered, so the
    // bridge is provably mid-flight when cancel fires.
    let started = Instant::now();
    while bytes_count.load(Ordering::Relaxed) == 0 && started.elapsed() < Duration::from_secs(1) {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        bytes_count.load(Ordering::Relaxed) > 0,
        "service must have written at least one chunk through the bridge before cancel",
    );

    session.cancel();
    drop(session);

    // Give the bridge ample time to attempt firing on_server_closed.
    // The gate must suppress every call.
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        closed_count.load(Ordering::Relaxed),
        0,
        "cancel() must suppress on_server_closed on the FFI lifetime gate; firing it after cancel re-opens the Swift CallbackBox UAF",
    );

    engine.stop(0);
}

/// Natural-EOF flow (Swift dispatcher's `on_client_eof()` path)
/// must fire `on_server_closed` exactly once after the bridge
/// drains the response direction. This is the contract the
/// dispatcher relies on to run `closeWhenDrained` on its writer
/// pump and deliver every queued response byte to the originating
/// app before closing the write side.
///
/// Modelled by activating a session, having the service write a
/// response and end naturally, signalling client EOF through
/// `on_client_eof`, then asserting the close callback fires.
#[test]
fn tcp_on_client_eof_drains_response_and_fires_close() {
    let closed_count = Arc::new(AtomicUsize::new(0));
    let bytes = Arc::new(Mutex::new(Vec::<u8>::new()));

    let bytes_for_handler = bytes.clone();
    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(move |meta| {
            let _ = bytes_for_handler;
            FlowAction::Intercept {
                meta,
                service: service_fn(
                    |bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                        let Bridge {
                            mut ingress,
                            egress: _egress,
                        } = bridge;
                        // Drain the client-side EOF, then write the
                        // response and close. Mirrors a real
                        // request/response cycle: client sends a
                        // request, then half-closes; service echoes
                        // a fixed response.
                        let mut sink = vec![0_u8; 1024];
                        while let Ok(n) = ingress.read(&mut sink).await {
                            if n == 0 {
                                break;
                            }
                        }
                        _ = ingress.write_all(b"response-body-bytes").await;
                        Ok(())
                    },
                )
                .boxed(),
            }
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);

    let closed_count_cb = closed_count.clone();
    let bytes_cb = bytes.clone();
    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
            .with_remote_endpoint(HostWithPort::example_domain_with_port(443)),
        move |chunk| {
            bytes_cb.lock().extend_from_slice(chunk);
            TcpDeliverStatus::Accepted
        },
        || {},
        move || {
            closed_count_cb.fetch_add(1, Ordering::Relaxed);
        },
    ) else {
        panic!("expected intercept session");
    };
    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});

    // Send a request byte so `on_client_eof` takes the
    // saw-client-bytes branch (drops `client_tx`); without prior
    // bytes it falls through to `cancel()` and the close becomes
    // suppressed by the FFI-lifetime gate.
    _ = session.on_client_bytes(b"request");
    session.on_client_eof();

    let started = Instant::now();
    while closed_count.load(Ordering::Relaxed) == 0 && started.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        closed_count.load(Ordering::Relaxed),
        1,
        "natural EOF must fire on_server_closed so the dispatcher can drain its writer pump",
    );
    assert_eq!(
        bytes.lock().as_slice(),
        b"response-body-bytes",
        "response bytes must reach the on_server_bytes sink before close fires",
    );

    engine.stop(0);
}

#[test]
fn tcp_on_client_bytes_signals_paused_when_ingress_channel_full() {
    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |_: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move { Ok(()) },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine_with_tcp_channel_capacity(handler, 2);

    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
            .with_remote_endpoint(HostWithPort::example_domain_with_port(80)),
        |_| TcpDeliverStatus::Accepted,
        || {},
        || {},
    ) else {
        panic!("expected intercept session");
    };

    let chunk = vec![0u8; 16];
    let mut accepted = 0usize;
    let mut paused = 0usize;
    for _ in 0..10 {
        match session.on_client_bytes(&chunk) {
            TcpDeliverStatus::Accepted => accepted += 1,
            TcpDeliverStatus::Paused => paused += 1,
            TcpDeliverStatus::Closed => panic!("unexpected Closed before teardown"),
        }
    }

    assert_eq!(accepted, 2, "channel capacity is 2");
    assert_eq!(paused, 8);

    engine.stop(0);
}

#[test]
fn tcp_demand_callback_fires_after_ingress_channel_drains() {
    let demand_count = Arc::new(AtomicUsize::new(0));
    let demand_count_clone = demand_count.clone();
    let (notify_tx, notify_rx) = std::sync::mpsc::channel::<()>();

    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                    let Bridge {
                        mut ingress,
                        egress: _egress,
                    } = bridge;
                    let mut buf = vec![0u8; 4096];
                    loop {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        match ingress.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                    Ok(())
                },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine_with_tcp_channel_capacity(handler, 2);

    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
            .with_remote_endpoint(HostWithPort::example_domain_with_port(80)),
        |_| TcpDeliverStatus::Accepted,
        move || {
            demand_count_clone.fetch_add(1, Ordering::Relaxed);
            _ = notify_tx.send(());
        },
        || {},
    ) else {
        panic!("expected intercept session");
    };

    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});

    let chunk = vec![0u8; 4096];
    let mut got_paused = false;
    for _ in 0..1000 {
        if matches!(session.on_client_bytes(&chunk), TcpDeliverStatus::Paused) {
            got_paused = true;
            break;
        }
    }
    assert!(got_paused, "expected the bounded channel to fill up");

    _ = notify_rx.recv_timeout(Duration::from_secs(2));
    assert!(
        demand_count.load(Ordering::Relaxed) >= 1,
        "demand callback should fire when the bridge frees a slot"
    );

    engine.stop(0);
}

#[test]
fn tcp_bridge_write_failure_closes_ingress_channel() {
    let (closed_tx, closed_rx) = std::sync::mpsc::channel::<()>();

    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |_: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move { Ok(()) },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine_with_tcp_channel_capacity(handler, 2);

    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
            .with_remote_endpoint(HostWithPort::example_domain_with_port(80)),
        |_| TcpDeliverStatus::Accepted,
        || {},
        move || {
            _ = closed_tx.send(());
        },
    ) else {
        panic!("expected intercept session");
    };

    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});

    let chunk = vec![0u8; 1024];
    let mut saw_closed = false;
    for _ in 0..200 {
        if matches!(session.on_client_bytes(&chunk), TcpDeliverStatus::Closed) {
            saw_closed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        saw_closed,
        "on_client_bytes must report Closed after a bridge write failure"
    );

    _ = closed_rx.recv_timeout(Duration::from_secs(1));
    engine.stop(0);
}

#[test]
fn tcp_on_bytes_signals_closed_after_session_cancel() {
    // After `cancel()`, the FFI byte-delivery calls MUST surface
    // `Closed` (not `Paused`) so the Swift pumps terminate immediately.
    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |_: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move { Ok(()) },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);

    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
            .with_remote_endpoint(HostWithPort::example_domain_with_port(80)),
        |_| TcpDeliverStatus::Accepted,
        || {},
        || {},
    ) else {
        panic!("expected intercept session");
    };

    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});
    session.cancel();

    let chunk = vec![0u8; 16];
    assert_eq!(
        session.on_client_bytes(&chunk),
        TcpDeliverStatus::Closed,
        "on_client_bytes must report Closed after cancel"
    );
    assert_eq!(
        session.on_egress_bytes(&chunk),
        TcpDeliverStatus::Closed,
        "on_egress_bytes must report Closed after cancel"
    );

    engine.stop(0);
}

#[test]
fn tcp_bridge_idle_timeout_unwinds_session() {
    // Service holds the bridge open without doing any I/O so the bridge has
    // no progress to observe; the idle timeout backstop should close it.
    let (close_tx, close_rx) = std::sync::mpsc::channel::<()>();

    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(move |meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                    let Bridge {
                        ingress: stream,
                        egress,
                    } = bridge;
                    let _hold = (stream, egress);
                    std::future::pending::<()>().await;
                    Ok(())
                },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine_with_tcp_idle_timeout(handler, Duration::from_millis(100));

    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp),
        |_| TcpDeliverStatus::Accepted,
        || {},
        move || {
            _ = close_tx.send(());
        },
    ) else {
        panic!("expected intercept session");
    };
    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});

    let started = Instant::now();
    close_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("on_server_closed within 2s");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(80),
        "idle bridge unwound too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "idle bridge unwound too late: {elapsed:?}"
    );

    engine.stop(0);
}

#[test]
fn tcp_bridge_observes_per_flow_shutdown_via_session_cancel() {
    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(move |meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                    let Bridge {
                        ingress: stream,
                        egress,
                    } = bridge;
                    let _hold = (stream, egress);
                    std::future::pending::<()>().await;
                    Ok(())
                },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);

    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp),
        |_| TcpDeliverStatus::Accepted,
        || {},
        || {},
    ) else {
        panic!("expected intercept session");
    };
    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});

    // Give the bridge a moment to register, then cancel — should return
    // promptly without blocking even though the service is still parked.
    std::thread::sleep(Duration::from_millis(20));
    let started = Instant::now();
    session.cancel();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "session cancel took too long: {elapsed:?}"
    );

    engine.stop(0);
}

/// `cancel()` on an activated session must still run the flow's close epilogue
/// (the `"tcp flow closed"` telemetry). Otherwise a cancelled flow logs an open
/// with no matching close — a phantom "leaked" flow in the leak-hunting traces.
#[test]
fn tcp_cancel_after_activate_still_emits_close_telemetry() {
    // Distinctive id that can't collide with the `next_flow_id()` sequence.
    const ENG1_FLOW_ID: u64 = 0xE1E1_0001;
    install_close_capture();

    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(move |meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                    // Park holding both halves so only the flow-guard
                    // cancellation (from `cancel()`) can end the serve loop.
                    let Bridge {
                        ingress: stream,
                        egress,
                    } = bridge;
                    let _hold = (stream, egress);
                    std::future::pending::<()>().await;
                    Ok(())
                },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);

    let mut meta = TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
        .with_remote_endpoint(HostWithPort::example_domain_with_port(443));
    meta.flow_id = ENG1_FLOW_ID;

    let SessionFlowAction::Intercept(mut session) =
        engine.new_tcp_session(meta, |_| TcpDeliverStatus::Accepted, || {}, || {})
    else {
        panic!("expected intercept session");
    };
    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});
    std::thread::sleep(Duration::from_millis(20));

    session.cancel();

    let started = Instant::now();
    while !flow_was_closed(ENG1_FLOW_ID) && started.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        flow_was_closed(ENG1_FLOW_ID),
        "cancel() must let the service task run its close epilogue (no phantom leaked flow)",
    );

    engine.stop(0);
}

/// Engine shutdown must wake a TCP task that is still waiting for `activate`.
/// The pending session deliberately retains `bridge_tx`, so sender closure
/// cannot be what releases the task.
#[test]
fn tcp_engine_stop_before_activate_emits_exactly_one_shutdown_close() {
    const FLOW_ID: u64 = 0xE1E1_0002;
    install_close_capture();

    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |_bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                    std::future::pending::<()>().await;
                    Ok(())
                },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);
    let mut meta = TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp);
    meta.flow_id = FLOW_ID;

    let SessionFlowAction::Intercept(session) =
        engine.new_tcp_session(meta, |_| TcpDeliverStatus::Accepted, || {}, || {})
    else {
        panic!("expected intercept session");
    };

    // Keep `session` alive and unactivated across stop: the service task must
    // observe engine cancellation directly instead of waiting for bridge_tx.
    engine.stop(0);
    assert_eq!(flow_close_count(FLOW_ID), 1);
    assert_eq!(flow_close_reason(FLOW_ID).as_deref(), Some("shutdown"));

    drop(session);
    assert_eq!(
        flow_close_count(FLOW_ID),
        1,
        "dropping the retained pending session must not emit a second close"
    );
}

fn assert_tcp_service_panic_runs_close_epilogue(flow_id: u64, panic_while_polling: bool) {
    install_close_capture();

    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(move |meta| {
            let service: TestTcpService = if panic_while_polling {
                service_fn(
                    |_bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                        panic!("synthetic tcp service poll panic")
                    },
                )
                .boxed()
            } else {
                service_fn(
                    |_bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| -> std::future::Ready<
                        Result<(), Infallible>,
                    > { panic!("synthetic tcp service construction panic") },
                )
                .boxed()
            };
            FlowAction::Intercept { meta, service }
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);
    let (closed_tx, closed_rx) = std::sync::mpsc::sync_channel(1);
    let mut meta = TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp);
    meta.flow_id = flow_id;

    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        meta,
        |_| TcpDeliverStatus::Accepted,
        || {},
        move || _ = closed_tx.send(()),
    ) else {
        panic!("expected intercept session");
    };
    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});

    closed_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("panicking service must still notify Swift close");
    let started = Instant::now();
    while !flow_was_closed(flow_id) && started.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        flow_was_closed(flow_id),
        "panicking service must still run structured and dial9 close epilogue"
    );
    assert_eq!(
        flow_close_reason(flow_id).as_deref(),
        Some("service_panic"),
        "construction and poll panics must retain their distinct flow-wide close reason",
    );

    engine.stop(0);
}

#[test]
fn tcp_service_construction_panic_runs_close_epilogue() {
    assert_tcp_service_panic_runs_close_epilogue(0xE1E1_1001, false);
}

#[test]
fn tcp_service_poll_panic_runs_close_epilogue() {
    assert_tcp_service_panic_runs_close_epilogue(0xE1E1_1002, true);
}

#[test]
fn tcp_idle_close_contains_service_destruction_panic() {
    assert_tcp_service_destruction_panic_runs_close_epilogue(0xE1E1_1003, false);
}

#[test]
fn tcp_engine_shutdown_contains_service_destruction_panic() {
    assert_tcp_service_destruction_panic_runs_close_epilogue(0xE1E1_1004, true);
}

fn assert_tcp_service_destruction_panic_runs_close_epilogue(flow_id: u64, shutdown: bool) {
    install_close_capture();

    struct PanicOnDrop {
        _bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
            panic!("synthetic TCP service destruction panic");
        }
    }

    let drops = Arc::new(AtomicUsize::new(0));
    let service_drops = drops.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let handler = TestHandler {
        tcp_matcher: Arc::new(move |meta| {
            let ready_tx = ready_tx.clone();
            let drops = service_drops.clone();
            FlowAction::Intercept {
                meta,
                service: service_fn(
                    move |bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| {
                        let ready_tx = ready_tx.clone();
                        let drops = drops.clone();
                        async move {
                            let guard = PanicOnDrop {
                                _bridge: bridge,
                                drops,
                            };
                            _ = ready_tx.send(());
                            std::future::pending::<()>().await;
                            drop(guard);
                            Ok::<(), Infallible>(())
                        }
                    },
                )
                .boxed(),
            }
        }),
        ..TestHandler::passthrough()
    };
    let builder = TransparentProxyEngineBuilder::new(TestHandlerFactory(handler))
        .with_runtime_factory(TestRuntimeFactory);
    let engine = if shutdown {
        builder.without_tcp_idle_timeout()
    } else {
        builder.with_tcp_idle_timeout(Duration::from_millis(20))
    }
    .build()
    .expect("build engine");
    let (closed_tx, closed_rx) = std::sync::mpsc::channel();
    let ingress_closed_tx = closed_tx.clone();
    let mut meta = TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp);
    meta.flow_id = flow_id;
    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        meta,
        |_| TcpDeliverStatus::Accepted,
        || {},
        move || _ = ingress_closed_tx.send(BridgeDirection::Ingress),
    ) else {
        panic!("expected intercept session");
    };
    session.activate(
        |_| TcpDeliverStatus::Accepted,
        || {},
        move || _ = closed_tx.send(BridgeDirection::Egress),
    );
    ready_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("service must hold its guard before termination");

    if !shutdown {
        let started = Instant::now();
        while flow_close_count(flow_id) < 2 && started.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            flow_close_count(flow_id),
            2,
            "idle must run both close epilogues"
        );
    }
    engine.stop(0);

    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(flow_close_count(flow_id), 2);
    assert_eq!(flow_close_reason(flow_id).as_deref(), Some("service_panic"));
    let closed = closed_rx.try_iter().collect::<Vec<_>>();
    assert_eq!(closed.len(), 2, "each directional callback must fire once");
    assert!(
        closed
            .iter()
            .any(|direction| matches!(direction, BridgeDirection::Ingress))
    );
    assert!(
        closed
            .iter()
            .any(|direction| matches!(direction, BridgeDirection::Egress))
    );
    drop(session);
    assert_eq!(
        flow_close_count(flow_id),
        2,
        "session drop must not repeat close"
    );
}

/// A server-speaks-first flow whose client half-closes without sending must not
/// be fast-cancelled: after `on_client_eof` the egress side stays alive
/// (`on_egress_bytes` still returns `Accepted`).
#[test]
fn tcp_client_eof_after_server_bytes_keeps_egress_alive() {
    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                    let Bridge {
                        ingress: stream,
                        egress,
                    } = bridge;
                    let _hold = (stream, egress);
                    std::future::pending::<()>().await;
                    Ok(())
                },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);

    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
            .with_remote_endpoint(HostWithPort::example_domain_with_port(443)),
        |_| TcpDeliverStatus::Accepted,
        || {},
        || {},
    ) else {
        panic!("expected intercept session");
    };
    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});

    // Server speaks first; client then half-closes having sent nothing.
    assert_eq!(
        session.on_egress_bytes(b"server-hello"),
        TcpDeliverStatus::Accepted
    );
    session.on_client_eof();

    // The flow must NOT have been cancelled: the egress direction is still open.
    assert_eq!(
        session.on_egress_bytes(b"more-response"),
        TcpDeliverStatus::Accepted,
        "server-speaks-first flow must survive a byte-less client EOF",
    );

    engine.stop(0);
}

/// Preconnect churn that closes before activation still fast-cancels without
/// exposing either FFI close callback.
#[test]
fn tcp_client_eof_before_activate_with_no_bytes_fast_cancels() {
    let server_closed = Arc::new(AtomicUsize::new(0));
    let egress_closed = Arc::new(AtomicUsize::new(0));
    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |_: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move { Ok(()) },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);

    let server_closed_cb = server_closed.clone();
    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
            .with_remote_endpoint(HostWithPort::example_domain_with_port(443)),
        |_| TcpDeliverStatus::Accepted,
        || {},
        move || {
            server_closed_cb.fetch_add(1, Ordering::Relaxed);
        },
    ) else {
        panic!("expected intercept session");
    };
    session.on_client_eof();
    let egress_closed_cb = egress_closed.clone();
    session.activate(
        |_| TcpDeliverStatus::Accepted,
        || {},
        move || {
            egress_closed_cb.fetch_add(1, Ordering::Relaxed);
        },
    );

    assert_eq!(
        session.on_egress_bytes(b"x"),
        TcpDeliverStatus::Closed,
        "pre-activate byte-less EOF must fast-cancel the flow",
    );
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(server_closed.load(Ordering::Relaxed), 0);
    assert_eq!(egress_closed.load(Ordering::Relaxed), 0);

    engine.stop(0);
}

#[test]
fn tcp_client_eof_after_activate_with_no_bytes_half_closes() {
    let server_closed = Arc::new(AtomicUsize::new(0));
    let egress_closed = Arc::new(AtomicUsize::new(0));
    let (eof_seen_tx, eof_seen_rx) = std::sync::mpsc::channel::<()>();
    let release = Arc::new(tokio::sync::Notify::new());

    let release_for_matcher = release.clone();
    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(move |meta| {
            let release = release_for_matcher.clone();
            let eof_seen_tx = eof_seen_tx.clone();
            FlowAction::Intercept {
                meta,
                service: service_fn(
                    move |bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| {
                        let release = release.clone();
                        let eof_seen_tx = eof_seen_tx.clone();
                        async move {
                            let Bridge {
                                mut ingress,
                                egress,
                            } = bridge;
                            let mut sink = Vec::new();
                            _ = ingress.read_to_end(&mut sink).await;
                            _ = eof_seen_tx.send(());
                            release.notified().await;
                            drop((ingress, egress));
                            Ok(())
                        }
                    },
                )
                .boxed(),
            }
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);

    let server_closed_cb = server_closed.clone();
    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
            .with_remote_endpoint(HostWithPort::example_domain_with_port(443)),
        |_| TcpDeliverStatus::Accepted,
        || {},
        move || {
            server_closed_cb.fetch_add(1, Ordering::Relaxed);
        },
    ) else {
        panic!("expected intercept session");
    };
    let egress_closed_cb = egress_closed.clone();
    session.activate(
        |_| TcpDeliverStatus::Accepted,
        || {},
        move || {
            egress_closed_cb.fetch_add(1, Ordering::Relaxed);
        },
    );

    session.on_client_eof();
    eof_seen_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("service must observe the activated client EOF");
    assert_eq!(
        session.on_egress_bytes(b"response-after-empty-request"),
        TcpDeliverStatus::Accepted,
        "activated client EOF must leave the response direction alive",
    );
    release.notify_one();

    let started = Instant::now();
    while (server_closed.load(Ordering::Relaxed) == 0 || egress_closed.load(Ordering::Relaxed) == 0)
        && started.elapsed() < Duration::from_secs(2)
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(server_closed.load(Ordering::Relaxed), 1);
    assert_eq!(egress_closed.load(Ordering::Relaxed), 1);

    engine.stop(0);
}

/// Upstream that ends with `end` (EOF when `None`) once the client's bytes reached it.
#[derive(ExtensionsRef)]
struct EndingUpstream {
    end: Option<ErrorKind>,
    received: bool,
    reader: Option<Waker>,
    extensions: Extensions,
}

impl EndingUpstream {
    fn new(end: Option<ErrorKind>) -> Self {
        Self {
            end,
            received: false,
            reader: None,
            extensions: Extensions::new(),
        }
    }
}

impl AsyncRead for EndingUpstream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.received {
            this.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(match this.end {
            Some(kind) => Err(kind.into()),
            None => Ok(()),
        })
    }
}

impl AsyncWrite for EndingUpstream {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.received = true;
        if let Some(reader) = this.reader.take() {
            reader.wake();
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Serve `service`, send one client chunk, and return the flow's terminal error code and
/// whether its egress was aborted, once the client-facing close callback fired.
fn terminal_state_at_close(service: TestTcpService) -> (i32, bool) {
    terminal_state_at_close_with(service, build_engine)
}

fn terminal_state_at_close_with(
    service: TestTcpService,
    build: impl FnOnce(TestHandler) -> TransparentProxyEngine<TestHandler>,
) -> (i32, bool) {
    let (closed_tx, closed_rx) = std::sync::mpsc::channel::<(i32, bool)>();
    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(move |meta| FlowAction::Intercept {
            meta,
            service: service.clone(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build(handler);
    let signals = Arc::new(Mutex::new(None::<Arc<TcpPerFlowSignals>>));
    let close_signals = signals.clone();
    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
            .with_remote_endpoint(HostWithPort::example_domain_with_port(443)),
        |_| TcpDeliverStatus::Accepted,
        || {},
        move || {
            let signals = close_signals.lock();
            let signals = signals.as_ref().unwrap();
            _ = closed_tx.send((signals.terminal_error_code(), signals.egress_aborted()));
        },
    ) else {
        panic!("expected intercept session");
    };
    *signals.lock() = Some(session.signals.clone());
    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});
    // A service that ends without reading can close the flow before this chunk lands.
    let delivered = session.on_client_bytes(b"request");
    assert!(
        matches!(
            delivered,
            TcpDeliverStatus::Accepted | TcpDeliverStatus::Closed
        ),
        "{delivered:?}"
    );
    let state = closed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the flow must close");
    engine.stop(0);
    state
}

/// The egress can end before the session is activated; the service must still see that
/// end on its first egress read, not a channel that never yields.
#[test]
fn an_egress_end_before_activate_reaches_the_service() {
    for failed in [false, true] {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let service = service_fn(
            move |Bridge {
                      ingress: _ingress,
                      mut egress,
                  }: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| {
                let done_tx = done_tx.clone();
                async move {
                    let mut buffer = [0; 16];
                    let read = egress.read(&mut buffer).await.map_err(|error| error.kind());
                    _ = done_tx.send(read);
                    Ok::<_, Infallible>(())
                }
            },
        )
        .boxed();
        let handler = TestHandler {
            app_message_handler: Arc::new(|_| None),
            tcp_matcher: Arc::new(move |meta| FlowAction::Intercept {
                meta,
                service: service.clone(),
            }),
            udp_matcher: Arc::new(|_| FlowAction::Passthrough),
            tcp_egress_options: None,
            on_sleep: None,
            on_wake: None,
        };
        let engine = build_engine(handler);
        let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
            TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp)
                .with_remote_endpoint(HostWithPort::example_domain_with_port(443)),
            |_| TcpDeliverStatus::Accepted,
            || {},
            || {},
        ) else {
            panic!("expected intercept session");
        };
        if failed {
            session.on_egress_error();
        } else {
            session.on_egress_eof();
        }
        session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});
        let read = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the service's egress read must end");
        if failed {
            assert!(read.is_err(), "{read:?}");
        } else {
            assert_eq!(read, Ok(0));
        }
        engine.stop(0);
    }
}

#[test]
fn hand_written_panicking_future_publishes_error_before_drop() {
    struct PanicsOnPoll(#[expect(dead_code)] BridgeIo<crate::TcpFlow, crate::NwTcpStream>);
    impl std::future::Future for PanicsOnPoll {
        type Output = Result<(), Infallible>;
        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
            panic!("hand-written poll keeps its bridge in the future");
        }
    }
    assert_eq!(
        terminal_state_at_close(service_fn(PanicsOnPoll).boxed()),
        (libc::EIO, false)
    );
}

#[test]
fn engine_stop_publishes_cancellation_inside_both_close_callbacks() {
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(move |meta| {
            let started_tx = started_tx.clone();
            FlowAction::Intercept {
                meta,
                service: service_fn(move |bridge| {
                    let started_tx = started_tx.clone();
                    async move {
                        let _bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream> = bridge;
                        started_tx.send(()).unwrap();
                        std::future::pending::<Result<(), Infallible>>().await
                    }
                })
                .boxed(),
            }
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine(handler);
    let signals = Arc::new(Mutex::new(None::<Arc<TcpPerFlowSignals>>));
    let codes = Arc::new(Mutex::new(Vec::new()));
    let closed = {
        let signals = signals.clone();
        let codes = codes.clone();
        move || {
            codes
                .lock()
                .push(signals.lock().as_ref().unwrap().terminal_error_code())
        }
    };
    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp),
        |_| TcpDeliverStatus::Accepted,
        || {},
        closed.clone(),
    ) else {
        panic!("expected intercept");
    };
    *signals.lock() = Some(session.signals.clone());
    session.activate(|_| TcpDeliverStatus::Accepted, || {}, closed);
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    engine.stop(0);
    assert_eq!(*codes.lock(), vec![libc::ECANCELED, libc::ECANCELED]);
}

fn give_up() -> Result<(), Infallible> {
    panic!("the service gave up mid-response")
}

/// A flow the engine ends (its service panicked, or it idled out) is not an
/// orderly end: Swift reads the code when the close callbacks fire, and a zero
/// there means a FIN that passes a truncated response off as a complete one.
#[test]
fn tcp_flows_the_engine_ends_are_not_orderly() {
    let polled = service_fn(
        |Bridge {
             mut ingress,
             egress: _egress,
         }: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
            _ = ingress.write_all(b"partial").await;
            give_up()
        },
    )
    .boxed();
    assert_eq!(
        terminal_state_at_close(polled),
        (libc::EIO, false),
        "panic while served"
    );

    let built = service_fn(
        |_bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| -> std::future::Ready<
            Result<(), Infallible>,
        > { std::future::ready(give_up()) },
    )
    .boxed();
    assert_eq!(
        terminal_state_at_close(built),
        (libc::EIO, false),
        "panic while built"
    );

    let parked = service_fn(
        |bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
            let _bridge = bridge;
            std::future::pending::<Result<(), Infallible>>().await
        },
    )
    .boxed();
    assert_eq!(
        terminal_state_at_close_with(parked, |handler| {
            build_engine_with_tcp_idle_timeout(handler, Duration::from_millis(100))
        }),
        (libc::ETIMEDOUT, false),
        "idle"
    );
}

#[test]
fn tcp_relay_reflects_an_upstream_reset_and_keeps_an_orderly_end() {
    for (end, expected) in [
        (Some(ErrorKind::ConnectionReset), libc::ECONNRESET),
        (Some(ErrorKind::ConnectionAborted), libc::ECONNRESET),
        (None, 0),
        (Some(ErrorKind::BrokenPipe), 0),
        (Some(ErrorKind::UnexpectedEof), 0),
    ] {
        let service = service_fn(
            move |Bridge {
                      ingress,
                      egress: _egress,
                  }: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                _ = IoForwardService::new(WeakScope::detached())
                    .serve(Bridge::io(ingress, EndingUpstream::new(end)))
                    .await;
                Ok::<_, Infallible>(())
            },
        )
        .boxed();
        assert_eq!(
            terminal_state_at_close(service),
            (expected, false),
            "{end:?}"
        );
    }
}

#[test]
fn tcp_bridge_ends_each_publish_their_own_abort() {
    // (abort ingress, abort egress): an egress abort shows even after an earlier abnormal end.
    for (abort_ingress, abort_egress) in [(true, false), (false, true), (true, true)] {
        let service = service_fn(
            move |Bridge { ingress, egress }: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                let ingress_abort = ingress
                    .extensions()
                    .get_arc::<AbortIo>()
                    .expect("the ingress publishes an AbortIo");
                let egress_abort = egress
                    .extensions()
                    .get_arc::<AbortIo>()
                    .expect("the egress publishes an AbortIo");
                assert!(
                    !Arc::ptr_eq(&ingress_abort, &egress_abort),
                    "each end publishes its own"
                );
                for (abort, enabled) in [(ingress_abort, abort_ingress), (egress_abort, abort_egress)] {
                    if enabled {
                        abort.abort();
                        abort.abort();
                    }
                }
                Ok::<_, Infallible>(())
            },
        )
        .boxed();
        assert_eq!(
            terminal_state_at_close(service),
            (libc::ECONNRESET, abort_egress),
            "abort ingress: {abort_ingress}, abort egress: {abort_egress}"
        );
    }
}

/// Cancellation wins before the task takes the activated bridge.
/// Its close callbacks must see ECANCELED.
#[test]
fn shutdown_before_bridge_handoff_publishes_cancellation() {
    let handler = TestHandler {
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |_bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async {
                    panic!("cancelled flow must never enter its service");
                    #[expect(unreachable_code)]
                    Ok(())
                },
            )
            .boxed(),
        }),
        ..TestHandler::passthrough()
    };
    let engine = TransparentProxyEngineBuilder::new(TestHandlerFactory(handler))
        .with_runtime_factory(paused_test_runtime)
        .build()
        .unwrap();
    let signals = Arc::new(Mutex::new(None::<Arc<TcpPerFlowSignals>>));
    let codes = Arc::new(Mutex::new(Vec::new()));
    let closed = {
        let signals = signals.clone();
        let codes = codes.clone();
        move || {
            codes
                .lock()
                .push(signals.lock().as_ref().unwrap().terminal_error_code())
        }
    };
    let SessionFlowAction::Intercept(mut session) = engine.new_tcp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp),
        |_| TcpDeliverStatus::Accepted,
        || {},
        closed.clone(),
    ) else {
        panic!("expected intercept")
    };
    *signals.lock() = Some(session.signals.clone());
    let guard = session.pending.as_ref().unwrap().flow_scope.clone();
    let stop = session.flow_stop_tx.take().unwrap();
    engine.rt.as_ref().unwrap().block_on_borrowed(async {
        stop.send(()).unwrap();
        guard.cancelled().await;
        // No yield between observing cancellation and handing over the bridge:
        // the biased receive selects shutdown with both inputs ready.
        session.activate(|_| TcpDeliverStatus::Accepted, || {}, closed);
        tokio::task::yield_now().await;
    });
    drop(guard);
    let actual = codes.lock().clone();
    stop_paused_engine(engine);
    assert_eq!(actual, [libc::ECANCELED, libc::ECANCELED]);
}

/// A session kept without activation observes its flow scope only: the engine stop drains
/// promptly once the flow task ended, and a late activation does nothing.
#[test]
fn a_retained_pending_session_does_not_hold_the_engine_stop() {
    const FLOW_ID: u64 = 0xE1E1_0906;
    install_close_capture();

    let handler = TestHandler {
        app_message_handler: Arc::new(|_| None),
        tcp_matcher: Arc::new(|meta| FlowAction::Intercept {
            meta,
            service: service_fn(
                |_bridge: BridgeIo<crate::TcpFlow, crate::NwTcpStream>| async move {
                    std::future::pending::<()>().await;
                    Ok(())
                },
            )
            .boxed(),
        }),
        udp_matcher: Arc::new(|_| FlowAction::Passthrough),
        tcp_egress_options: None,
        on_sleep: None,
        on_wake: None,
    };
    let engine = build_engine_with_stop_drain_max_wait(handler, Duration::from_secs(1));
    let mut meta = TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp);
    meta.flow_id = FLOW_ID;
    let SessionFlowAction::Intercept(mut session) =
        engine.new_tcp_session(meta, |_| TcpDeliverStatus::Accepted, || {}, || {})
    else {
        panic!("expected intercept session");
    };

    let start = Instant::now();
    engine.stop(0);
    let elapsed = start.elapsed();
    assert_eq!(flow_close_count(FLOW_ID), 1);
    assert!(
        elapsed < Duration::from_millis(500),
        "the retained session held the drain for {elapsed:?}"
    );
    assert_eq!(flow_close_reason(FLOW_ID).as_deref(), Some("shutdown"));

    session.activate(|_| TcpDeliverStatus::Accepted, || {}, || {});
    drop(session);
    assert_eq!(flow_close_count(FLOW_ID), 1, "no second close");
}
