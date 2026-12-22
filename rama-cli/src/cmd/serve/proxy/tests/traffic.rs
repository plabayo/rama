use rama::{
    futures::stream,
    graceful::WeakScope,
    http::{
        HeaderMap, Version,
        body::Frame,
        client::http_connect,
        core::h2,
        header,
        inspect::control::{Config, ControlConnection, Decision, ResponseSpec},
        proto::h2::{PseudoHeader, PseudoHeaderOrder},
        proxy::mitm::HttpMitmRelay,
    },
    io::Bridge,
    layer::ArcLayer,
    net::{Protocol, stream::SocketAddresses, test_utils::client::MockSocket},
};

use super::*;

#[test]
fn default_is_shared_http_and_socks5_on_loopback_8080() {
    let cli = TestCli::parse_from(["test"]);
    let listeners = resolve_listeners(&cli.proxy);
    assert_eq!(
        listeners
            .iter()
            .find(|(address, _)| *address == default_bind())
            .map(|(_, protocols)| protocols),
        Some(&BTreeSet::from([
            ProxyProtocol::Http,
            ProxyProtocol::Socks5,
        ]))
    );
    assert!(!cli.proxy.lazy_connect);
    assert!(!cli.proxy.no_upstream_proxy_forward_auth);
    assert!(!cli.proxy.upstream_proxy_tunnel);
    assert!(cli.proxy.mitm.is_none());
    assert_eq!(cli.proxy.body_limit, 0);
    assert_eq!(cli.proxy.capture_total_limit, DEFAULT_CAPTURE_TOTAL_LIMIT);
    assert_eq!(cli.proxy.capture_websocket_messages, 10_000);
    assert!(cli.proxy.adaptation.icap.is_none());
    assert!(cli.proxy.adaptation.icap_reqmod);
    assert!(cli.proxy.adaptation.icap_respmod);
    assert_eq!(
        cli.proxy.adaptation.icap_preview,
        DEFAULT_ICAP_PREVIEW_BYTES
    );
    assert!(!cli.proxy.adaptation.icap_allow_204);
    assert!(!cli.proxy.adaptation.icap_allow_206);
    assert_eq!(
        cli.proxy.adaptation.icap_connections,
        DEFAULT_ICAP_CONNECTIONS
    );
    assert_eq!(
        cli.proxy.adaptation.icap_timeout.get(),
        DEFAULT_ICAP_TIMEOUT_SECS
    );
    assert_eq!(
        cli.proxy.adaptation.icap_idle_timeout,
        DEFAULT_ICAP_IDLE_TIMEOUT_SECS
    );
    assert!(!cli.proxy.adaptation.icap_insecure);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_http_and_socks5_listener_forwards_end_to_end() {
    let (origin, origin_task) = spawn_plain_origin("shared-proxy-ok").await;
    let proxy_address = loopback_bind_address();
    let proxy_arg = proxy_address.to_string();
    let cli = TestCli::parse_from(["test", "--bind", proxy_arg.as_str()]);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown = Scope::new().with_signal(async move {
        _ = shutdown_rx.await;
    });
    let (proxy_address, _inspector_address) = start_proxy(&shutdown, cli.proxy).await;

    for scheme in ["http", "socks5h"] {
        let proxy = format!("{scheme}://{proxy_address}");
        let (status, body) = get_via_proxy(origin, &proxy).await;
        assert_eq!(status, StatusCode::OK, "proxy scheme {scheme}");
        assert_eq!(body, "shared-proxy-ok", "proxy scheme {scheme}");
    }

    shutdown_proxy(shutdown_tx, shutdown).await;
    origin_task.abort();
}

/// The proxy forwards trailers as received, also those whose definitions do not allow trailers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_proxy_forwards_trailers_as_received() {
    let listener = TcpListener::bind_address(SocketAddress::local_ipv4(0), WeakScope::detached())
        .await
        .unwrap();
    let origin = listener.local_addr().unwrap();
    let origin_task = tokio::spawn(listener.serve(
        HttpServer::auto(WeakScope::detached()).service(service_fn(|_request: Request| async {
            let mut trailers = HeaderMap::new();
            trailers.insert(header::SET_COOKIE, HeaderValue::from_static("a=b"));
            trailers.insert("x-checksum", HeaderValue::from_static("abc"));
            let body = Body::from_frame_stream(stream::iter([
                Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"body"))),
                Ok(Frame::trailers(trailers)),
            ]));
            let response = Response::new(body);
            // Like any origin that sends a trailer its definition does not allow.
            response.extensions().insert(ForbiddenTrailers::AllowAll);
            Ok::<_, Infallible>(response)
        })),
    ));
    let proxy_address = loopback_bind_address();
    let proxy_arg = proxy_address.to_string();
    let cli = TestCli::parse_from(["test", "--bind", proxy_arg.as_str()]);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown = Scope::new().with_signal(async move {
        _ = shutdown_rx.await;
    });
    let (proxy_address, _inspector_address) = start_proxy(&shutdown, cli.proxy).await;

    let request = Request::builder()
        .uri(format!("http://{origin}/trailers"))
        .header(header::TE, "trailers")
        .extension(ProxyRoute::Proxy(
            format!("http://{proxy_address}").parse().unwrap(),
        ))
        .body(Body::empty())
        .unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(10),
        EasyHttpWebClient::default().serve(request),
    )
    .await
    .expect("proxy request timed out")
    .expect("proxy request failed");
    let body = response.into_body().collect().await.unwrap();
    let trailers = body.trailers().cloned().unwrap_or_default();
    assert_eq!(body.to_bytes(), "body");
    assert_eq!(
        trailers.get(header::SET_COOKIE).map(HeaderValue::as_bytes),
        Some(&b"a=b"[..]),
        "{trailers:?}"
    );
    assert_eq!(
        trailers.get("x-checksum").map(HeaderValue::as_bytes),
        Some(&b"abc"[..]),
        "{trailers:?}"
    );

    shutdown_proxy(shutdown_tx, shutdown).await;
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_proxy_listener_forwards_end_to_end() {
    let (origin, origin_task) = spawn_plain_origin("https-proxy-ok").await;
    let proxy_address = loopback_bind_address();
    let proxy_arg = proxy_address.to_string();
    let cli = TestCli::parse_from(["test", "--bind", proxy_arg.as_str(), "--protocol", "https"]);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown = Scope::new().with_signal(async move {
        _ = shutdown_rx.await;
    });
    let (proxy_address, _inspector_address) = start_proxy(&shutdown, cli.proxy).await;

    let proxy = format!("https://{proxy_address}");
    let (status, body) = get_via_proxy(origin, &proxy).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "https-proxy-ok");

    shutdown_proxy(shutdown_tx, shutdown).await;
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_mitm_dashboard_http_and_socks5_share_a_listener_end_to_end() {
    let (origin, origin_task) = spawn_plain_origin("shared-dashboard-ok").await;
    let proxy_address = loopback_bind_address();
    let proxy_arg = proxy_address.to_string();
    let cli = TestCli::parse_from(["test", "--bind", proxy_arg.as_str(), "--mitm"]);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown = Scope::new().with_signal(async move {
        _ = shutdown_rx.await;
    });
    let (proxy_address, _inspector_address) = start_proxy(&shutdown, cli.proxy).await;

    for scheme in ["http", "socks5h"] {
        let (status, body) = get_via_proxy(origin, &format!("{scheme}://{proxy_address}")).await;
        assert_eq!(status, StatusCode::OK, "proxy scheme {scheme}");
        assert_eq!(body, "shared-dashboard-ok", "proxy scheme {scheme}");
    }

    let client = EasyHttpWebClient::default();
    let response = client
        .serve(
            Request::builder()
                .uri(format!("http://{proxy_address}/"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    response.into_body().collect().await.unwrap();
    let response = client
        .serve(dashboard_request(
            Request::builder()
                .uri(format!("http://{proxy_address}/"))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("'unsafe-eval'")
    );
    let html = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&html);
    assert!(html.contains("Rama Proxy Inspector"));
    let session = dashboard_session_id(&html);
    let response = client
        .serve(dashboard_request(
            Request::builder()
                .uri(format!(
                    "http://{proxy_address}/events?datastar=%7B%22session%22%3A%22{session}%22%7D"
                ))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let mut events = response.into_body();
    let event = next_sse_event(&mut events).await;
    assert!(event.contains(&origin.to_string()));
    assert!(event.contains("1 req ·"));
    assert!(!event.contains("0 req ·"));
    drop(events);
    drop(client);

    shutdown_proxy(shutdown_tx, shutdown).await;
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_http_summary_includes_ingress_and_egress_socket_addresses() {
    let (origin, origin_task) = spawn_plain_origin("socket-summary").await;
    let store = crate::cmd::serve::proxy::capture::test_store(
        8,
        8,
        mib_u64(1),
        Arc::new(UserAgentDatabase::try_embedded().unwrap()),
    )
    .unwrap();
    let ingress_local: SocketAddress = "127.0.0.1:8080".parse().unwrap();
    let ingress_peer: SocketAddress = "127.0.0.1:54321".parse().unwrap();
    let connection_id = store
        .begin_connection_if_enabled(
            Some(SocketAddresses {
                local_address: Some(ingress_local),
                peer_address: ingress_peer,
            }),
            Protocol::HTTP,
            None,
        )
        .unwrap();
    store.confirm_connection(connection_id);
    let client = proxy_client(ProxyClientConfig {
        capture: Some(store.clone()),
        inspection: store.inspection_state(),
        ..ProxyClientConfig::for_tests()
    });
    let request = Request::builder()
        .uri(format!("http://{origin}/socket-summary"))
        .extension(ConnectionId(connection_id))
        .body(Body::empty())
        .unwrap();
    let response = client.serve(request).await.unwrap();
    response.into_body().collect().await.unwrap();

    let details = store.details(1).await.unwrap();
    let connection = details.connection.as_ref().unwrap();
    assert_eq!(connection.local_address, Some(ingress_local));
    assert_eq!(connection.peer_address, Some(ingress_peer));
    let upstream = details
        .metadata
        .upstream
        .get_ref::<SocketAddresses>()
        .unwrap();
    assert!(upstream.local_address.is_some());
    assert_eq!(upstream.peer_address, origin);
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_har_controller_records_proxy_traffic_end_to_end() {
    let (origin, origin_task) = spawn_plain_origin("har-proxy-ok").await;
    let directory = rama::utils::fs::tempdir().unwrap();
    let path = directory.path().join("proxy.har");
    let har = HarController::default();
    har.start(path.clone()).await.unwrap();
    let upstream = UpstreamProxyConfig::new(None, false, &[]).unwrap();
    let client = proxy_client(ProxyClientConfig {
        har: har.clone(),
        upstream,
        ..ProxyClientConfig::for_tests()
    });
    let response = client
        .serve(
            Request::builder()
                .uri(format!("http://{origin}/har-e2e"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "har-proxy-ok"
    );
    har.stop().await;

    let document: serde_json::Value =
        serde_json::from_slice(&tokio::fs::read(path).await.unwrap()).unwrap();
    let entries = document["log"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0]["request"]["url"],
        format!("http://{origin}/har-e2e")
    );
    assert_eq!(entries[0]["response"]["status"], 200);
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_connect_is_mitm_relayed_end_to_end() {
    let origin_listener =
        TcpListener::bind_address(SocketAddress::local_ipv4(0), WeakScope::detached())
            .await
            .unwrap();
    let origin_address = origin_listener.local_addr().unwrap();
    let origin_tls = TlsServerConfig::new()
        .try_with_generated_server_auth(GeneratedServerAuthConfig::default())
        .unwrap()
        .with_alpn_http_auto();
    let origin_http = HttpServer::auto(WeakScope::detached()).service(service_fn(
        |_request: Request| async move {
            Ok::<_, Infallible>(Response::new(Body::from("mitm-roundtrip-ok")))
        },
    ));
    let origin_task = tokio::spawn(origin_listener.serve(TlsAcceptorService::new(
        origin_tls,
        origin_http,
        false,
    )));

    let proxy_address = loopback_bind_address();
    let ui_address = loopback_bind_address();
    let proxy_arg = proxy_address.to_string();
    let mitm_arg = format!("--mitm={ui_address}");
    let cli = TestCli::parse_from(["test", "--bind", proxy_arg.as_str(), mitm_arg.as_str()]);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown = Scope::new().with_signal(async move {
        _ = shutdown_rx.await;
    });
    let (proxy_address, inspector_address) = start_proxy(&shutdown, cli.proxy).await;
    assert!(inspector_address.is_some(), "inspector listener bound");

    let tls_config = TlsClientConfig::new().with_server_verify(ServerVerifyMode::Disable);
    let client = EasyHttpWebClient::connector_builder(WeakScope::detached())
        .with_default_transport_connector()
        .with_default_dns_connector()
        .with_default_proxy_support()
        .with_tls_support_using_boringssl(tls_config)
        .with_default_http_connector()
        .without_connection_pool()
        .build_client();
    let request = Request::builder()
        .uri(format!("https://{origin_address}/ping"))
        .extension(ProxyRoute::Proxy(
            format!("http://{proxy_address}").parse().unwrap(),
        ))
        .body(Body::empty())
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(10), client.serve(request))
        .await
        .expect("MITM request timed out")
        .expect("MITM request failed");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "mitm-roundtrip-ok"
    );

    shutdown_proxy(shutdown_tx, shutdown).await;
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mitm_relays_the_client_pseudo_header_order_from_inside_the_tunnel() {
    let origin_listener =
        TcpListener::bind_address(SocketAddress::local_ipv4(0), WeakScope::detached())
            .await
            .unwrap();
    let origin_address = origin_listener.local_addr().unwrap();
    let origin_tls = TlsServerConfig::new()
        .try_with_generated_server_auth(GeneratedServerAuthConfig::default())
        .unwrap()
        .with_alpn_http_auto();
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let origin_http =
        HttpServer::auto(WeakScope::detached()).service(service_fn(move |request: Request| {
            let _sent = seen_tx.send((
                request.version(),
                request.extensions().get_ref::<PseudoHeaderOrder>().cloned(),
            ));
            async move { Ok::<_, Infallible>(Response::new(Body::from("ok"))) }
        }));
    let origin_task = tokio::spawn(origin_listener.serve(TlsAcceptorService::new(
        origin_tls,
        origin_http,
        false,
    )));

    let proxy_address = loopback_bind_address();
    let ui_address = loopback_bind_address();
    let proxy_arg = proxy_address.to_string();
    let mitm_arg = format!("--mitm={ui_address}");
    let cli = TestCli::parse_from(["test", "--bind", proxy_arg.as_str(), mitm_arg.as_str()]);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown = Scope::new().with_signal(async move {
        _ = shutdown_rx.await;
    });
    let (proxy_address, _inspector_address) = start_proxy(&shutdown, cli.proxy).await;

    let tls_config = TlsClientConfig::new()
        .with_server_verify(ServerVerifyMode::Disable)
        .with_alpn_http_2();
    let client = EasyHttpWebClient::connector_builder(WeakScope::detached())
        .with_default_transport_connector()
        .with_default_dns_connector()
        .with_default_proxy_support()
        .with_tls_support_using_boringssl(tls_config)
        .with_default_http_connector()
        .without_connection_pool()
        .build_client();
    // The MITM serves this request on a connection forked from the tunnel it arrived in.
    let order = PseudoHeaderOrder::from_iter([
        PseudoHeader::Path,
        PseudoHeader::Authority,
        PseudoHeader::Scheme,
        PseudoHeader::Method,
    ]);
    let request = Request::builder()
        .uri(format!("https://{origin_address}/ping"))
        .version(Version::HTTP_2)
        .extension(ProxyRoute::Proxy(
            format!("http://{proxy_address}").parse().unwrap(),
        ))
        .extension(order.clone())
        .body(Body::empty())
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(10), client.serve(request))
        .await
        .expect("MITM request timed out")
        .expect("MITM request failed");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(seen.recv().await, Some((Version::HTTP_2, Some(order))));

    shutdown_proxy(shutdown_tx, shutdown).await;
    origin_task.abort();
}

#[tokio::test]
async fn http2_blocking_and_connection_release_preserve_sibling_streams() {
    let store = capture::test_store(
        8,
        8,
        kib_u64(1),
        Arc::new(UserAgentDatabase::try_embedded().unwrap()),
    )
    .unwrap();
    let control = store.control();
    control
        .configure(
            0,
            Config {
                enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
    let (client_io, ingress_io) = tokio::io::duplex(kib(64));
    let (egress_io, origin_io) = tokio::io::duplex(kib(64));
    let calls = Arc::new(AtomicUsize::new(0));
    let origin_calls = calls.clone();
    let origin = tokio::spawn(async move {
        let mut connection = h2::server::handshake(MockSocket::new(origin_io))
            .await
            .unwrap();
        while let Some(Ok((_, mut reply))) = connection.accept().await {
            origin_calls.fetch_add(1, Ordering::Relaxed);
            reply
                .send_response(
                    Response::builder()
                        .header("x-upstream", "yes")
                        .body(())
                        .unwrap(),
                    true,
                )
                .unwrap();
        }
    });
    let ingress = MockSocket::new(ingress_io);
    let id = store
        .begin_connection_if_enabled(None, Protocol::HTTPS, None)
        .unwrap();
    ingress.extensions().insert(ConnectionId(id));
    ingress.extensions().insert(ControlConnection::new(id));
    let middleware = CaptureHttpLayer::new(Some(store.clone()));
    let relay = tokio::spawn(async move {
        Box::pin(
            HttpMitmRelay::new(WeakScope::detached())
                .with_http_middleware((middleware, ArcLayer::new()))
                .serve(Bridge::io(ingress, MockSocket::new(egress_io))),
        )
        .await
        .unwrap();
    });
    let request = |path: &str| {
        Request::builder()
            .uri(format!("https://origin.test/{path}"))
            .version(Version::HTTP_2)
            .body(Body::empty())
            .unwrap()
    };
    let conn = Arc::new(
        http_connect(
            MockSocket::new(client_io),
            request("setup"),
            WeakScope::detached(),
        )
        .await
        .unwrap()
        .conn,
    );
    let first_conn = conn.clone();
    let first_request = request("blocked");
    let first = tokio::spawn(async move { first_conn.serve(first_request).await.unwrap() });
    let first_id = approval_id(&store, Direction::Ingress).await;
    let second_conn = conn.clone();
    let second_request = request("replacement");
    let second = tokio::spawn(async move { second_conn.serve(second_request).await.unwrap() });
    let mut changes = control.subscribe_changes();
    tokio::time::timeout(Duration::from_secs(3), async {
        while control.snapshot().pending.len() != 2 {
            changes.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    control.resolve(first_id, Decision::Block).unwrap();
    let response = first.await.unwrap();
    assert_eq!(response.status().as_u16(), 403);
    assert!(!response.headers().contains_key("connection"));
    response.into_body().collect().await.unwrap();
    assert!(!second.is_finished());
    let second_id = approval_id(&store, Direction::Ingress).await;
    assert_eq!(control.pending(second_id).unwrap().connection, id);
    control.resolve(second_id, Decision::forward()).unwrap();
    let response_id = approval_id(&store, Direction::Egress).await;
    control
        .resolve(
            response_id,
            Decision::Respond {
                response: ResponseSpec::error(StatusCode::SERVICE_UNAVAILABLE, "locally replaced"),
            },
        )
        .unwrap();
    let response = second.await.unwrap();
    assert_eq!(response.status().as_u16(), 503);
    assert!(!response.headers().contains_key("connection"));
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "locally replaced"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let third_conn = conn.clone();
    let third_request = request("release");
    let third = tokio::spawn(async move { third_conn.serve(third_request).await.unwrap() });
    let id = approval_id(&store, Direction::Ingress).await;
    control
        .resolve(
            id,
            Decision::Connection {
                headers: None,
                status: None,
                payload: None,
            },
        )
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), third)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.headers()["x-upstream"], "yes");
    response.into_body().collect().await.unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), conn.serve(request("future")))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    response.into_body().collect().await.unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 3);
    assert!(control.snapshot().pending.is_empty());
    drop(conn);
    relay.abort();
    origin.abort();
}
