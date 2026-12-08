#![cfg(any(
    feature = "boring",
    all(feature = "rustls", any(feature = "aws-lc", feature = "ring"))
))]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "an integration test's fixtures fail the test by panicking"
)]
//! Serving an endpoint's connections with a service, and draining them on shutdown.

mod runtime;

use std::{
    convert::Infallible,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use rama_core::{
    Service,
    extensions::ExtensionsRef as _,
    futures::FutureExt as _,
    graceful::{Cause, Scope, WeakScope, scope_context},
    service::service_fn,
};
#[cfg(target_os = "macos")]
use rama_net::socket::interfaces;
use rama_net::{
    address::{HostWithPort, SocketAddress, SocketAddressV6},
    client::{ConnectRequest, ConnectorTarget},
    stream::SocketInfo,
};
use rama_quic::{
    Connection, ConnectionError, Endpoint,
    client::{QuicConnector, SharedQuicEndpoint},
    tls::default_tls_provider,
};
use rama_quic_proto::{TransportErrorCode, VarInt};
use rama_tls::client::TlsClientConfig;
use runtime::{Identities, connect, exchange};
use tokio::{
    sync::{Notify, mpsc, oneshot},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);

fn localhost() -> SocketAddr {
    SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)
}

async fn server(identities: &Identities) -> Endpoint {
    Endpoint::build(WeakScope::detached())
        .with_server_config(identities.server_config())
        .bind_address(localhost())
        .await
        .expect("the server binds")
}

async fn client() -> Endpoint {
    Endpoint::build(WeakScope::detached())
        .bind_address(localhost())
        .await
        .expect("the client binds")
}

#[tokio::test]
async fn reusing_a_direct_dial_request_keeps_the_native_target() {
    timeout(DEADLINE, async {
        #[cfg(target_os = "macos")]
        let (ip, zone) = {
            let zone = interfaces()
                .unwrap()
                .iter()
                .find(|interface| interface.name() == "lo0")
                .and_then(|interface| interface.index())
                .unwrap();
            assert_ne!(zone, 0);
            ("fe80::1".parse::<Ipv6Addr>().unwrap(), zone)
        };
        #[cfg(not(target_os = "macos"))]
        let (ip, zone) = (Ipv6Addr::LOCALHOST, 0);
        let identities = Identities::new();
        let address = SocketAddress::from(SocketAddressV6::new(ip, 0, 7, zone));
        let server =
            Endpoint::bind_server(WeakScope::detached(), identities.server_config(), address)
                .await
                .unwrap();
        let address = address.with_port(server.local_addr().unwrap().port());
        let accept = server.clone();
        let served = tokio::spawn(async move {
            let mut peers = Vec::new();
            for _ in 0..2 {
                peers.push(
                    accept
                        .accept()
                        .await
                        .unwrap()
                        .accept()
                        .unwrap()
                        .await
                        .unwrap(),
                );
            }
            peers
        });
        let tls = TlsClientConfig::new()
            .try_with_server_trust_anchors([identities.anchor()])
            .unwrap()
            .with_alpn(
                [b"rama-quic-runtime".as_slice().into()]
                    .into_iter()
                    .collect(),
            );
        let quic = QuicConnector::new(
            SharedQuicEndpoint::supplied(
                Endpoint::build(WeakScope::detached())
                    .bind_address(address.with_port(0))
                    .await
                    .unwrap(),
                WeakScope::detached(),
            ),
            tls,
            default_tls_provider().unwrap(),
        );
        let input = ConnectRequest::new(HostWithPort::localhost_domain_with_port(address.port()));
        input.extensions().insert(ConnectorTarget::Socket(address));

        let first = Box::pin(quic.serve(input)).await.unwrap();
        assert!(
            first
                .input
                .extensions()
                .get_ref::<ConnectorTarget>()
                .unwrap()
                .socket_address()
                .unwrap()
                .eq_exact(&address)
        );
        let second = Box::pin(quic.serve(first.input)).await.unwrap();
        assert!(
            second
                .input
                .extensions()
                .get_ref::<ConnectorTarget>()
                .unwrap()
                .socket_address()
                .unwrap()
                .eq_exact(&address)
        );
        let _peers = served.await.unwrap();
        server.close(0u32, b"test complete");
    })
    .await
    .unwrap();
}

/// Echo one bidirectional stream, once `release` allows it, then wait for the peer to close.
async fn echo(connection: Connection, release: Arc<Notify>) -> Result<(), Infallible> {
    let Ok((mut send, mut recv)) = connection.accept_bi().await else {
        return Ok(());
    };
    let got = recv.read_to_end(1024).await.expect("the request completes");
    release.notified().await;
    send.write_all(&got).await.expect("the answer is written");
    send.finish().expect("the answer ends");
    _ = connection.closed().await;
    Ok(())
}

#[tokio::test]
async fn served_connections_carry_their_socket_info() {
    let identities = Identities::new();
    let server = server(&identities).await;
    let addr = server.local_addr().unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let service = service_fn({
        let release = release.clone();
        move |connection: Connection| {
            let info = connection
                .extensions()
                .get_ref::<SocketInfo>()
                .map(|info| info.address_pair());
            tx.send(info).unwrap();
            echo(connection, release.clone())
        }
    });
    let served = tokio::spawn(server.clone().serve(WeakScope::detached(), service));

    let client = client().await;
    for payload in [b"first".as_slice(), b"second"] {
        let connection = connect(&client, &identities, addr).await;
        release.notify_one();
        timeout(DEADLINE, exchange(&connection, payload))
            .await
            .expect("the exchange completes");
        let addresses = rx
            .recv()
            .await
            .unwrap()
            .expect("the connection carries its socket info");
        assert_eq!(
            addresses.peer_address,
            SocketAddress::from(client.local_addr().unwrap())
        );
        assert_eq!(addresses.local_address, Some(SocketAddress::from(addr)));
        connection.close(VarInt::from(0u32), b"done");
    }

    server.close(VarInt::from(0u32), b"done");
    timeout(DEADLINE, served)
        .await
        .expect("serving ends once the endpoint closes")
        .unwrap();
    assert!(server.is_closed());
}

#[tokio::test]
async fn served_connections_carry_the_executor_scope() {
    let identities = Identities::new();
    let server = server(&identities).await;
    let addr = server.local_addr().unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let service = service_fn({
        let release = release.clone();
        move |connection: Connection| {
            tx.send(scope_context(connection.extensions()).and_then(WeakScope::into_scope))
                .unwrap();
            echo(connection, release.clone())
        }
    });
    let root = Scope::new();
    let served = tokio::spawn(server.clone().serve(root.clone_weak(), service));

    let client = client().await;
    let connection = connect(&client, &identities, addr).await;
    release.notify_one();
    timeout(DEADLINE, exchange(&connection, b"scoped"))
        .await
        .expect("the exchange completes");
    let scope = rx
        .recv()
        .await
        .unwrap()
        .expect("the connection carries the scope");
    assert!(!scope.is_cancelled());
    root.cancel(Cause::Owner);
    assert!(scope.is_cancelled());
    drop(scope);

    connection.close(VarInt::from(0u32), b"done");
    timeout(DEADLINE, served)
        .await
        .expect("serving ends once its connections ended after the cancel")
        .unwrap();
}

#[tokio::test]
async fn connections_after_a_rebind_carry_the_new_socket_address() {
    let identities = Identities::new();
    let server = server(&identities).await;
    let first = server.local_addr().unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let service = service_fn({
        let release = release.clone();
        move |connection: Connection| {
            let info = connection
                .extensions()
                .get_ref::<SocketInfo>()
                .map(|info| info.local_addr());
            tx.send(info).unwrap();
            echo(connection, release.clone())
        }
    });
    let served = tokio::spawn(server.clone().serve(WeakScope::detached(), service));
    let client = client().await;

    // Serving is under way on the first socket before the endpoint moves.
    let mut rebound = None;
    for payload in [b"first".as_slice(), b"rebound"] {
        let addr = rebound.unwrap_or(first);
        let connection = connect(&client, &identities, addr).await;
        release.notify_one();
        timeout(DEADLINE, exchange(&connection, payload))
            .await
            .expect("the exchange completes");
        let local_addr = rx
            .recv()
            .await
            .unwrap()
            .expect("the connection carries its socket info");
        assert_eq!(local_addr, Some(SocketAddress::from(addr)));
        connection.close(VarInt::from(0u32), b"done");

        if rebound.is_none() {
            server
                .rebind_std_socket(std::net::UdpSocket::bind(localhost()).unwrap())
                .unwrap();
            let moved = server.local_addr().unwrap();
            assert_ne!(moved.port(), first.port());
            rebound = Some(moved);
        }
    }

    server.close(VarInt::from(0u32), b"done");
    timeout(DEADLINE, served).await.unwrap().unwrap();
}

#[tokio::test]
async fn a_failed_handshake_does_not_stop_serving() {
    let identities = Identities::new();
    let server = server(&identities).await;
    let addr = server.local_addr().unwrap();
    let release = Arc::new(Notify::new());
    let service = service_fn({
        let release = release.clone();
        move |connection: Connection| echo(connection, release.clone())
    });
    let served = tokio::spawn(server.clone().serve(WeakScope::detached(), service));

    let client = client().await;
    let strangers = Identities::new();
    let refused = client
        .connect_with(strangers.client_config(), addr, runtime::SERVER_NAME)
        .unwrap()
        .await;
    assert!(refused.is_err(), "the untrusted handshake fails");

    let connection = connect(&client, &identities, addr).await;
    release.notify_one();
    timeout(DEADLINE, exchange(&connection, b"still served"))
        .await
        .expect("the exchange completes");
    connection.close(VarInt::from(0u32), b"done");

    server.close(VarInt::from(0u32), b"done");
    timeout(DEADLINE, served).await.unwrap().unwrap();
}

#[tokio::test]
async fn cancellation_refuses_new_attempts_and_drains_served_connections() {
    let identities = Identities::new();
    let server = server(&identities).await;
    let addr = server.local_addr().unwrap();
    let (signal, signalled) = oneshot::channel::<()>();
    let shutdown = Scope::new().with_signal(async move {
        _ = signalled.await;
    });
    let scope = shutdown.clone_weak();
    let release = Arc::new(Notify::new());
    let (accepted, mut accepted_rx) = mpsc::unbounded_channel();
    let service = service_fn({
        let release = release.clone();
        move |connection: Connection| {
            accepted.send(()).unwrap();
            echo(connection, release.clone())
        }
    });
    let served = tokio::spawn(server.clone().serve(scope, service));

    let client = client().await;
    let held = connect(&client, &identities, addr).await;
    let (mut send, mut recv) = held.open_bi().await.unwrap();
    send.write_all(b"in flight").await.unwrap();
    send.finish().unwrap();
    accepted_rx.recv().await.unwrap();

    signal.send(()).unwrap();
    let shutdown = tokio::spawn(shutdown.join());

    // An attempt that raced the signal is served too; once it is seen, every one is refused.
    timeout(DEADLINE, async {
        loop {
            match client
                .connect_with(identities.client_config(), addr, runtime::SERVER_NAME)
                .unwrap()
                .await
            {
                Err(ConnectionError::ConnectionClosed(close))
                    if close.error_code == TransportErrorCode::CONNECTION_REFUSED =>
                {
                    break;
                }
                Ok(raced) => {
                    raced.close(VarInt::from(0u32), b"raced");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("unexpected attempt outcome: {error:?}"),
            }
        }
    })
    .await
    .expect("new attempts are refused");
    assert!(!served.is_finished(), "the held connection is still served");
    assert!(!server.is_closed());

    release.notify_waiters();
    release.notify_one();
    let answer = timeout(DEADLINE, recv.read_to_end(1024))
        .await
        .expect("the drained connection answers")
        .unwrap();
    assert_eq!(answer, b"in flight");
    held.close(VarInt::from(0u32), b"done");

    timeout(DEADLINE, served)
        .await
        .expect("serving ends once served connections ended")
        .unwrap();
    assert!(server.is_closed());
    timeout(DEADLINE, shutdown)
        .await
        .expect("the graceful shutdown completes")
        .unwrap()
        .expect("not aborted");
}

/// A handshake the client stops answering has nothing to drain: a graceful shutdown refuses it,
/// as it refuses a new attempt, instead of waiting for the attempt to time out.
#[tokio::test]
async fn a_pending_handshake_is_refused_by_a_graceful_shutdown() {
    let identities = Identities::new();
    let server = server(&identities).await;
    let addr = server.local_addr().unwrap();
    let (signal, signalled) = oneshot::channel::<()>();
    let shutdown = Scope::new().with_signal(async move {
        _ = signalled.await;
    });
    let scope = shutdown.clone_weak();
    let release = Arc::new(Notify::new());
    let service = service_fn(move |connection: Connection| echo(connection, release.clone()));
    let served = tokio::spawn(server.clone().serve(scope, service));

    // Between client and server: the client's datagrams reach the server, but its answers are
    // withheld until `forward` is set, so the server's handshake stays in progress.
    let front = tokio::net::UdpSocket::bind(localhost()).await.unwrap();
    let back = tokio::net::UdpSocket::bind(localhost()).await.unwrap();
    let front_addr = front.local_addr().unwrap();
    let forward = Arc::new(AtomicBool::new(false));
    let (answered, mut answered_rx) = mpsc::unbounded_channel();
    let shim = tokio::spawn({
        let forward = forward.clone();
        async move {
            let mut from_client = vec![0; 65536];
            let mut from_server = vec![0; 65536];
            let mut client = None;
            loop {
                tokio::select! {
                    Ok((len, from)) = front.recv_from(&mut from_client) => {
                        client = Some(from);
                        _ = back.send_to(&from_client[..len], addr).await;
                    }
                    Ok((len, _)) = back.recv_from(&mut from_server) => {
                        _ = answered.send(());
                        if let Some(client) = client.filter(|_| forward.load(Ordering::SeqCst)) {
                            _ = front.send_to(&from_server[..len], client).await;
                        }
                    }
                }
            }
        }
    });
    let client = client().await;
    let attempt = tokio::spawn(
        client
            .connect_with(identities.client_config(), front_addr, runtime::SERVER_NAME)
            .unwrap(),
    );
    timeout(DEADLINE, answered_rx.recv())
        .await
        .expect("the server answers the attempt")
        .unwrap();

    forward.store(true, Ordering::SeqCst);
    signal.send(()).unwrap();
    timeout(Duration::from_secs(2), shutdown.join())
        .await
        .expect("the shutdown does not wait for the handshake")
        .expect("not aborted");
    let refused = match timeout(DEADLINE, attempt)
        .await
        .expect("the client learns of the refusal")
        .unwrap()
    {
        Err(error) => error,
        // The server's flight can reach the client just before the refusal: the handshake then
        // completes on the client, and the refusal closes that connection.
        Ok(connection) => timeout(DEADLINE, connection.closed())
            .await
            .expect("the client learns of the refusal"),
    };
    assert!(
        matches!(
            &refused,
            ConnectionError::ConnectionClosed(close)
                if close.error_code == TransportErrorCode::CONNECTION_REFUSED
        ),
        "{refused:?}"
    );
    timeout(DEADLINE, served)
        .await
        .expect("serving ends")
        .unwrap();
    assert!(server.is_closed());
    shim.abort();
}

/// A service that never ends holds a graceful drain, but not an abort: the hard phase ends
/// serving and closes the served connections.
#[tokio::test]
async fn an_abort_ends_the_drain_of_served_connections() {
    let identities = Identities::new();
    let server = server(&identities).await;
    let addr = server.local_addr().unwrap();
    let shutdown = Scope::new();
    let weak = shutdown.clone_weak();
    let (accepted, mut accepted_rx) = mpsc::unbounded_channel();
    let service = service_fn(move |connection: Connection| {
        accepted.send(()).unwrap();
        async move {
            std::future::pending::<()>().await;
            drop(connection);
            Ok::<_, Infallible>(())
        }
    });
    let served = tokio::spawn(server.clone().serve(shutdown.clone_weak(), service));

    let client = client().await;
    let held = connect(&client, &identities, addr).await;
    accepted_rx.recv().await.unwrap();

    shutdown.cancel(Cause::Owner);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!served.is_finished(), "the held connection is still served");
    assert!(held.close_reason().is_none());

    shutdown.abort(Cause::Owner);
    drop(shutdown);
    timeout(Duration::from_secs(2), served)
        .await
        .expect("serving ends at the abort")
        .unwrap();
    assert!(server.is_closed());
    // Every served task is gone with it: nothing holds the scope any more.
    assert!(
        weak.drained().now_or_never().is_some(),
        "no served task outlives the serve"
    );
    timeout(Duration::from_secs(2), held.closed())
        .await
        .expect("the served connection is closed");
}
