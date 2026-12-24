//! Ingress routing, address preservation and rolling deployments over TCP and QUIC.

use super::utils;

use rama::{
    Service as _,
    error::BoxError,
    graceful::{Cause, Scope, WeakScope},
    http::{
        Body, Request, Response, Version,
        body::util::BodyExt as _,
        client::EasyHttpWebClient,
        core::h3::{client, connection::Config},
        server::HttpServer,
        service::client::HttpClientExt as _,
    },
    net::{
        address::SocketAddress,
        proxy::backend::{Backend, BackendId, BackendPool},
        transport::TransportProtocol,
    },
    proxy::haproxy::{datagram, protocol::v2},
    quic::{
        ClientConfig, ConnectionIdGenerator as _, Endpoint,
        proxy::backend::{QuicBackendRouter, RoutedConnectionIdGenerator},
        tls::TlsOptions,
    },
    service::service_fn,
    tcp::server::TcpListener,
    telemetry::tracing,
    tls::{
        client::TlsClientConfig,
        server::{GeneratedServerAuthConfig, ServerAuthData},
    },
};
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener as TokioTcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    time::timeout,
};

// Reuse the same listeners and forwarding code with slow streaming backends.
#[path = "../../src/ingress_proxy.rs"]
#[expect(dead_code, reason = "the CLI entry point runs in a separate process")]
mod example;

use example::{LOCAL, Target, tcp};

fn single_listener(addr: SocketAddr) -> Target {
    let addr = addr.into();
    Target {
        readiness: addr,
        http: addr,
        https: addr,
        udp: addr,
    }
}

#[tokio::test]
#[ignore = "spawns example processes"]
async fn example_balances_new_connections_until_interrupted() {
    utils::init_tracing();
    let limit = Duration::from_secs(30);
    let mut server = utils::ExampleRunner::capturing(
        utils::example!("ingress_proxy"),
        ["127.0.0.1:0", "127.0.0.1:0"],
    );
    let line = server.wait_for_line("HTTP/1.1 listening on ", limit).await;
    let addr: SocketAddr = line.split_whitespace().last().unwrap().parse().unwrap();
    for backend in ["A", "B", "A", "B"] {
        let response = server
            .get(format!("http://{addr}/"))
            .header("connection", "close")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, format!("Hello from backend {backend}\n"));
    }
    assert!(server.interrupt_within(limit).await.success());
}

#[tokio::test]
async fn secure_listeners_share_a_port_and_respect_fixed_addresses() {
    let scope = Scope::new();
    let (tcp, udp) = example::bind_secure(&scope, LOCAL.into()).await.unwrap();
    let addr = udp.local_addr().unwrap();
    assert_eq!(tcp.local_addr().unwrap(), addr);

    // Keep UDP occupied. An explicit address must never move to another port.
    drop(tcp);
    let Err(error) = example::bind_secure(&scope, addr.into()).await else {
        panic!("bound an occupied QUIC port");
    };

    assert!(
        format!("{error:?}").contains("bind QUIC to HTTPS address"),
        "{error:?}"
    );
}

#[tokio::test]
async fn rolling_deployment() {
    utils::init_tracing();
    timeout(Duration::from_secs(60), drive_rollout(2))
        .await
        .unwrap()
        .unwrap();
}

/// Run explicitly with nextest --run-ignored=all. Each round transfers
/// 128 KiB per protocol over the same connections, paced by stream_range.
#[tokio::test]
#[ignore = "one-minute HTTP/2 and HTTP/3 persistence and migration test"]
async fn sustained_rollout() {
    utils::init_tracing();
    timeout(Duration::from_secs(180), drive_rollout(320))
        .await
        .unwrap()
        .unwrap();
}

async fn drive_rollout(rounds: usize) -> Result<(), BoxError> {
    let scope = Scope::new();
    let (tls, ingress) = example::bind_secure(&scope, LOCAL.into()).await?;
    let public = tls.local_addr()?;
    let egress = UdpSocket::bind(LOCAL).await?;
    let edge = egress.local_addr()?;
    let auth = ServerAuthData::new_generated(GeneratedServerAuthConfig::default())?;
    let anchor = auth.cert_chain.last().unwrap().clone();
    let mut routes = QuicBackendRouter::new(8192, Duration::from_secs(30));
    let (a, old_endpoint) = example::bind_backend(
        &scope,
        1,
        public,
        edge,
        auth.clone(),
        &mut routes,
        service_fn(|req| stream_range(req, 1)),
    )
    .await?;
    let (b, new_endpoint) = example::bind_backend(
        &scope,
        2,
        public,
        edge,
        auth,
        &mut routes,
        service_fn(|req| stream_range(req, 2)),
    )
    .await?;
    let old_h3 = serve_h3(&scope, old_endpoint.clone(), 1);
    let new_h3 = serve_h3(&scope, new_endpoint.clone(), 2);
    let pool = example::new_pool();
    pool.reconcile(1, vec![a.clone()]);
    example::admit(&pool, a.id, &scope).await?;
    let (retire, retired) = mpsc::channel(2);
    let udp_scope = scope.child();
    let relay = udp_scope.spawn_cancellable_task(controlled_udp(
        ingress,
        egress,
        pool.clone(),
        routes,
        retired,
    ));
    scope.spawn_task(tcp(tls, true, pool.clone()));

    let trust = TlsClientConfig::new().try_with_server_trust_anchors([anchor])?;
    let mut config = ClientConfig::try_from_rama_tls(
        &trust
            .clone()
            .with_alpn([b"h3".as_slice().into()].into_iter().collect()),
        TlsOptions::default(),
    )?;
    config.set_transport_config(example::transport()?);
    let client_bind = if public.is_ipv6() {
        SocketAddress::local_ipv6(0)
    } else {
        SocketAddress::local_ipv4(0)
    };
    let client = Endpoint::build(WeakScope::detached())
        .bind_client_address(client_bind)
        .await?;
    let get = async |client: &Endpoint| {
        let conn = client
            .connect_with(config.clone(), public, "localhost")?
            .await?;
        let (mut sender, driver) =
            client::handshake::<Body, _>(conn, Config::default(), WeakScope::detached())?;
        tokio::spawn(driver.run());
        let response = sender
            .send_request(
                Request::builder()
                    .uri("https://localhost/resource")
                    .header("range", "bytes=0-131071")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), 206);
        assert_eq!(
            response.headers()["x-original-peer"]
                .to_str()?
                .parse::<SocketAddr>()?,
            client.local_addr()?
        );
        Ok::<_, BoxError>((sender, response.into_body()))
    };

    let web = || {
        EasyHttpWebClient::connector_builder(WeakScope::detached())
            .with_default_tcp_connector()
            .with_default_dns_connector()
            .without_proxy_support()
            .with_default_tls_support(trust.clone())
            .with_default_http_connector()
            .with_default_connection_pool()
            .build_client()
    };
    let old = web();
    let url = format!("https://localhost:{}/resource", public.port());
    let h2 = old
        .get(url.as_str())
        .version(Version::HTTP_2)
        .header("range", "bytes=0-131071")
        .send()
        .await?;
    assert_eq!(h2.version(), Version::HTTP_2);
    assert_eq!(h2.status(), 206);
    let multiplex = old
        .get(url.as_str())
        .version(Version::HTTP_2)
        .header("range", "bytes=0-131071")
        .send()
        .await?;
    let other_client = Endpoint::build(WeakScope::detached())
        .bind_client_address(client_bind)
        .await?;
    let ((first, body), (parallel, parallel_body)) =
        tokio::try_join!(get(&client), get(&other_client))?;
    assert_ne!(client.local_addr()?, other_client.local_addr()?);

    pool.reconcile(2, vec![a.clone(), b.clone()]);
    example::admit(&pool, b.id, &scope).await?;
    let drain = pool.drain(a.id).unwrap();
    old_endpoint.set_server_config(None);
    old_h3.cancel(Cause::Reason("drain A"));

    // A new TCP connection must use B even while both old streams are live.
    let current = web();
    let fresh = current
        .get(url.as_str())
        .version(Version::HTTP_2)
        .header("range", "bytes=0-131071")
        .send()
        .await?;
    assert_eq!(fresh.status(), 206);
    let old_addr = client.local_addr()?;
    client.rebind_std_socket(std::net::UdpSocket::bind(client_bind.into_std())?)?;
    assert_ne!(client.local_addr()?, old_addr);
    let (mut second, other) = get(&client).await?;
    let (x, y, z) = tokio::try_join!(body.collect(), other.collect(), parallel_body.collect())?;
    assert_eq!(&z.to_bytes()[..], vec![1; 131072]);
    assert_eq!(&x.to_bytes()[..], vec![1; 131072]);
    assert_eq!(&y.to_bytes()[..], vec![2; 131072]);
    for response in [h2, multiplex] {
        assert_eq!(
            &response.into_body().collect().await?.to_bytes()[..],
            vec![1; 131072]
        );
    }
    assert_eq!(
        &fresh.into_body().collect().await?.to_bytes()[..],
        vec![2; 131072]
    );
    drop(old);
    drop((first, parallel));
    other_client.shutdown().await;

    old_endpoint.shutdown().await;
    retire.send(a.id).await?;
    drain.wait(Duration::from_secs(5)).await?;
    pool.reconcile(3, vec![b.clone()]);
    assert_eq!(pool.active(a.id), None);

    // Reuse both connections after retirement. Rebind the existing QUIC
    // connection repeatedly without admitting a new flow or losing bytes.
    let started = tokio::time::Instant::now();
    for round in 0..rounds {
        if round % 16 == 0 {
            let previous = client.local_addr()?;
            client.rebind_std_socket(std::net::UdpSocket::bind(client_bind.into_std())?)?;
            assert_ne!(client.local_addr()?, previous);
        }
        let h3 = second.send_request(
            Request::builder()
                .uri("https://localhost/resource")
                .header("range", "bytes=0-131071")
                .body(Body::empty())?,
        );
        let h2 = current
            .get(url.as_str())
            .version(Version::HTTP_2)
            .header("range", "bytes=0-131071")
            .send();
        let (h2, h3) = tokio::join!(h2, h3);
        let (h2, h3) = (h2?, h3?);
        assert_eq!(h2.version(), Version::HTTP_2);
        assert_eq!(h2.status(), 206);
        assert_eq!(h3.status(), 206);
        let (h2, h3) = tokio::join!(h2.into_body().collect(), h3.into_body().collect());
        for body in [h2?.to_bytes(), h3?.to_bytes()] {
            assert_eq!(body.len(), 131072);
            assert!(body.iter().all(|&byte| byte == 2));
        }
        assert_eq!(pool.active(b.id), Some(2), "one TCP and one endpoint lease");
    }
    tracing::info!(rounds, elapsed = ?started.elapsed(), "persistent H2/H3 transfers completed");
    drop((current, second));
    client.shutdown().await;

    udp_scope.cancel(Cause::Reason("simulate UDP loss"));
    assert!(relay.await?.is_none());
    new_endpoint.shutdown().await;
    drop((old_h3, new_h3, udp_scope));

    // A replay-safe GET may fall back after a failed QUIC connection attempt.
    // No bytes from an existing TCP stream are ever replayed by the edge.
    let retry = Endpoint::build(WeakScope::detached())
        .with_shutdown_budget(Duration::from_millis(250))
        .bind_client_address(client_bind)
        .await?;
    let attempt = retry.connect_with(config, public, "localhost")?;
    assert!(!matches!(
        timeout(Duration::from_millis(250), attempt).await,
        Ok(Ok(_))
    ));
    retry.shutdown().await;
    let fallback = web()
        .get(url.as_str())
        .version(Version::HTTP_2)
        .header("range", "bytes=0-131071")
        .send()
        .await?;
    assert_eq!(fallback.version(), Version::HTTP_2);
    assert_eq!(
        &fallback.into_body().collect().await?.to_bytes()[..],
        vec![2; 131072]
    );
    scope.cancel(Cause::Reason("done"));
    scope.join().await?;
    Ok(())
}

// A slow body keeps the response in flight while admission changes.
async fn stream_range(req: Request, id: u8) -> Result<Response, Infallible> {
    assert_eq!(req.headers()["range"], "bytes=0-131071");
    let chunks = rama::futures::stream::unfold(0, move |n| async move {
        if n == 32 {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        Some((Ok::<_, Infallible>(vec![id; 4096]), n + 1))
    });
    Ok(Response::builder()
        .status(206)
        .header("content-range", "bytes 0-131071/262144")
        .body(Body::from_stream(chunks))
        .expect("valid demo fixture"))
}

// Force Retry and echo the transport peer so the client can verify the private hop.
fn serve_h3(root: &Scope, listener: Endpoint, id: u8) -> Scope {
    let scope = root.child();
    let weak = scope.clone_weak();
    let requests = root.clone_weak();
    root.spawn_cancellable_task(async move {
        while let Some(incoming) = listener.accept().await {
            if !incoming.remote_address_validated() {
                if let Err(error) = incoming.retry() {
                    tracing::warn!(%error, "Retry failed");
                }
                continue;
            }
            let peer = incoming.remote_address();
            let service = HttpServer::new_http3(weak.clone()).service(service_fn(
                move |request: Request| async move {
                    let mut response = stream_range(request, id).await?;
                    response.headers_mut().insert(
                        "x-original-peer",
                        peer.to_string().parse().expect("socket address"),
                    );
                    Ok::<_, Infallible>(response)
                },
            ));
            let Ok(hold) = requests.try_hold() else { break };
            hold.into_spawn_task(async move {
                if let Ok(conn) = incoming.await {
                    tracing::info!(peer = %conn.remote_address(), id, "accepted QUIC");
                    if let Err(error) = service.serve(conn).await {
                        tracing::debug!(%error, "HTTP/3 completion");
                    }
                }
            });
        }
    });
    scope
}

#[tokio::test]
async fn socket_addresses_half_close_and_forced_shutdown() {
    for bind in [LOCAL, SocketAddress::local_ipv6(0).into_std()] {
        timeout(Duration::from_secs(5), async {
            let backend = TokioTcpListener::bind(LOCAL).await.unwrap();
            let addr = backend.local_addr().unwrap();
            let id = BackendId {
                backend: 1,
                incarnation: 1,
            };
            let pool = example::new_pool();
            let listener = TcpListener::bind_address(bind, WeakScope::detached())
                .await
                .unwrap();
            let public = listener.local_addr().unwrap();
            let relay = tokio::spawn(tcp(listener, false, pool.clone()));
            let mut rejected = TcpStream::connect(public).await.unwrap();
            assert_eq!(rejected.read(&mut [0]).await.unwrap(), 0);
            pool.reconcile(
                1,
                vec![Backend {
                    id,
                    target: single_listener(addr),
                    capabilities: vec![TransportProtocol::Tcp],
                }],
            );
            pool.probe(id, TransportProtocol::Tcp, |_| async { true })
                .await;
            let mut client = TcpStream::connect(public).await.unwrap();
            let src = client.local_addr().unwrap();
            let (mut peer, _) = backend.accept().await.unwrap();
            let fake = b"PROXY UNKNOWN\r\nopaque";
            client.write_all(fake).await.unwrap();
            client.shutdown().await.unwrap();
            let mut data = Vec::new();
            peer.read_to_end(&mut data).await.unwrap();
            let header = v2::Header::try_from(&data[..]).unwrap();
            assert_eq!(header.addresses, v2::Addresses::from((src, public)));
            assert_eq!(header.protocol, v2::Protocol::Stream);
            assert_eq!(&data[header.len()..], fake);
            peer.write_all(b"response").await.unwrap();
            peer.shutdown().await.unwrap();
            data.clear();
            client.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"response");
            let cancelled = TcpStream::connect(public).await.unwrap();
            let (mut abandoned, _) = backend.accept().await.unwrap();
            drop(cancelled);
            let mut header_only = Vec::new();
            abandoned.read_to_end(&mut header_only).await.unwrap();
            assert_eq!(
                v2::Header::try_from(&header_only[..]).unwrap().len(),
                header_only.len()
            );
            drop(abandoned);
            let _stalled = TcpStream::connect(public).await.unwrap();
            let (_accepted, _) = backend.accept().await.unwrap();
            let drain = pool.drain(id).unwrap();
            drain.force();
            drain.wait(Duration::from_secs(1)).await.unwrap();
            assert_eq!(pool.active(id), Some(0));
            drop(backend);

            let replacement = BackendId {
                backend: 1,
                incarnation: 2,
            };
            pool.reconcile(
                2,
                vec![Backend {
                    id: replacement,
                    // No listener can own port zero. A concurrent test could
                    // claim the released backend port before this failed dial.
                    target: single_listener(LOCAL),
                    capabilities: vec![TransportProtocol::Tcp],
                }],
            );
            pool.probe(replacement, TransportProtocol::Tcp, |_| async { true })
                .await;
            let mut failed = TcpStream::connect(public).await.unwrap();
            assert_eq!(failed.read(&mut [0]).await.unwrap(), 0);
            pool.drain(replacement)
                .unwrap()
                .wait(Duration::from_secs(1))
                .await
                .unwrap();
            relay.abort();
        })
        .await
        .unwrap();
    }
}

// Model a controller separately from the continuous example. Keep the same
// routing table across inventory changes and stop new admissions on loss.
async fn controlled_udp(
    ingress: UdpSocket,
    egress: UdpSocket,
    pool: Arc<BackendPool<Target>>,
    routes: QuicBackendRouter,
    mut retire: mpsc::Receiver<BackendId>,
) -> Result<(), BoxError> {
    let relay = example::udp_forwarder();
    let mut input =
        example::udp(ingress, egress, pool.clone(), routes, WeakScope::detached()).unwrap();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut deadline = None;
    loop {
        tokio::select! {
            biased;
            message = retire.recv(), if deadline.is_none() => {
                if let Some(id) = message {
                    input.router.get_mut().retire(id);
                } else {
                    input.router.get_mut().stop_admission();
                    deadline = Some(tokio::time::Instant::now() + Duration::from_secs(30));
                }
            }
            _ = tick.tick() => {
                let now = tokio::time::Instant::now();
                if deadline.is_some_and(|until| now >= until) {
                    return Err(std::io::Error::other("QUIC control channel lost").into());
                }
                input.router.get_mut().expire(now);
            }
            result = relay.forward_routed(&mut input) => return Ok(result?),
        }
    }
}

#[tokio::test]
async fn control_loss_keeps_existing_routes_only() {
    let bind = LOCAL;
    let ingress = UdpSocket::bind(bind).await.unwrap();
    let addr = ingress.local_addr().unwrap();
    let backend = UdpSocket::bind(bind).await.unwrap();
    let target = backend.local_addr().unwrap();
    let client = UdpSocket::bind(bind).await.unwrap();
    let id = BackendId {
        backend: 1,
        incarnation: 1,
    };
    let pool = example::new_pool();
    pool.reconcile(
        1,
        vec![Backend {
            id,
            target: single_listener(target),
            capabilities: vec![TransportProtocol::Udp],
        }],
    );
    pool.probe(id, TransportProtocol::Udp, |_| async { true })
        .await;
    let mut issuer = RoutedConnectionIdGenerator::from_key(&[9; 32]);
    let mut routes = QuicBackendRouter::new(8, Duration::from_secs(30));
    routes.register(id, issuer.clone());
    let (tx, rx) = mpsc::channel(1);
    let relay = tokio::spawn(controlled_udp(
        ingress,
        UdpSocket::bind(bind).await.unwrap(),
        pool.clone(),
        routes,
        rx,
    ));
    let mut initial = [0; 1200];
    initial[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
    initial[16..18].copy_from_slice(&[0x44, 0x9e]);
    let mut buf = [0; 1500];
    client.send_to(&initial, addr).await.unwrap();
    let n = timeout(Duration::from_secs(2), backend.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        datagram::decode_proxy_v2_datagram(&buf[..n]).unwrap().2,
        initial
    );
    drop(tx);
    initial[6] = 1;
    client.send_to(&initial, addr).await.unwrap();
    let mut short = [0x40; 40];
    short[1..21].copy_from_slice(&issuer.generate_cid());
    client.send_to(&short, addr).await.unwrap();
    let n = timeout(Duration::from_secs(2), backend.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        datagram::decode_proxy_v2_datagram(&buf[..n]).unwrap().2,
        short
    );
    let drain = pool.drain(id).unwrap();
    drain.force();
    drain.wait(Duration::from_secs(3)).await.unwrap();
    relay.abort();
}

/// Two independent endpoints, each at generation 1. Observe the actual wire
/// destination even when the client's source port changes or is reused.
#[tokio::test]
async fn quic_cids_route_retries_rotations_and_rebinding() {
    exercise_routes(16).await;
}

#[tokio::test]
#[ignore = "65,536 real UDP round trips with rotating synthetic QUIC CIDs"]
async fn sustained_cid_rotation_and_path_swaps() {
    exercise_routes(16384).await;
}

async fn exercise_routes(rounds: usize) {
    let ingress = UdpSocket::bind(LOCAL).await.unwrap();
    let egress = UdpSocket::bind(LOCAL).await.unwrap();
    let addr = ingress.local_addr().unwrap();
    let client = UdpSocket::bind(LOCAL).await.unwrap();
    let rebound = UdpSocket::bind(LOCAL).await.unwrap();
    let a = UdpSocket::bind(LOCAL).await.unwrap();
    let b = UdpSocket::bind(LOCAL).await.unwrap();
    let pool = example::new_pool();
    let mut routes = QuicBackendRouter::new(8, Duration::from_secs(30));
    let mut first = RoutedConnectionIdGenerator::from_key(&[1; 32]);
    let mut second = RoutedConnectionIdGenerator::from_key(&[2; 32]);
    let mut members = Vec::new();
    for (backend, socket, issuer) in [(1, &a, &first), (2, &b, &second)] {
        let id = BackendId {
            backend,
            incarnation: 1,
        };
        assert!(routes.register(id, issuer.clone()));
        members.push(Backend {
            id,
            target: single_listener(socket.local_addr().unwrap()),
            capabilities: vec![TransportProtocol::Udp],
        });
    }
    pool.reconcile(1, members.clone());
    for member in &members {
        pool.probe(member.id, TransportProtocol::Udp, |_| async { true })
            .await;
    }

    let edge = egress.local_addr().unwrap();
    let exchange = async |source: &UdpSocket, expected: &UdpSocket, packet: &[u8]| {
        source.send_to(packet, addr).await.unwrap();
        let mut buf = [0; datagram::MAX_PROXY_V2_DATAGRAM_SIZE];
        let (n, peer) = expected.recv_from(&mut buf).await.unwrap();
        assert_eq!(peer, edge);
        assert_eq!(
            datagram::decode_proxy_v2_datagram(&buf[..n]),
            Some((source.local_addr().unwrap(), addr, packet))
        );
        // Reply through the same shared egress socket. A stale client mapping
        // or a crossed reply will fail the peer or payload assertion.
        let frame = datagram::encode_proxy_v2_datagram(
            &mut buf,
            addr,
            source.local_addr().unwrap(),
            packet,
        )
        .unwrap();
        expected.send_to(frame, edge).await.unwrap();
        let (n, peer) = source.recv_from(&mut buf).await.unwrap();
        assert_eq!(peer, addr);
        assert_eq!(&buf[..n], packet);
    };
    let exercise = async {
        let mut initial = [0; 1200];
        initial[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
        initial[16..18].copy_from_slice(&[0x44, 0x9e]);
        exchange(&client, &a, &initial).await;
        exchange(&rebound, &a, &initial).await;
        initial[6] = 1;
        exchange(&client, &b, &initial).await;

        let mut left = [0x40; 1200];
        let mut right = [0x41; 1200];
        for _ in 0..rounds {
            left[1..21].copy_from_slice(&first.generate_cid());
            right[1..21].copy_from_slice(&second.generate_cid());
            tokio::join!(exchange(&client, &a, &left), exchange(&rebound, &b, &right));
            // Swap paths while keeping both server CIDs. Neither tuple owns
            // a backend. The next iteration also rotates both CIDs.
            tokio::join!(exchange(&rebound, &a, &left), exchange(&client, &b, &right));
        }
    };
    let relay = example::udp_forwarder();
    let mut input =
        example::udp(ingress, egress, pool.clone(), routes, WeakScope::detached()).unwrap();
    let started = tokio::time::Instant::now();
    tokio::select! {
        result = relay.forward_routed(&mut input) => panic!("relay ended: {result:?}"),
        result = timeout(Duration::from_secs(60), exercise) => result.unwrap(),
    }
    let elapsed = started.elapsed();
    let router = input.router.get_mut();
    let (expired, denied, misses) = router.routes().counters();
    assert_eq!((denied, misses), (0, 0));
    assert_eq!(router.routes().active() as u64 + expired, 2);
    for member in members {
        assert_eq!(pool.active(member.id), Some(1));
        router.retire(member.id);
        assert_eq!(pool.active(member.id), Some(0));
    }
    eprintln!("{} verified UDP round trips in {elapsed:?}", 4 * rounds + 3);
}
