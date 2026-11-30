use rama::{
    ServiceInput,
    error::{ErrorExt as _, extra::OpaqueError},
    http::{
        Body, Version,
        client::{
            EasyHttpWebClient, Http3Connector, HttpConnector, ProxyConnector, http_connect,
            masque_quic_transport,
        },
        conn::TargetHttpVersion,
        core::h3::{client, connection::Config as H3Config},
        datagram::HttpDatagramSession,
        header,
        io::upgrade::handle_upgrade,
        proto::ext::HttpDatagrams,
        proxy::ProxyRequestBody,
    },
    net::{
        address::{Domain, Host, HostWithPort, ProxyAddress, ProxyProtocol},
        client::{
            ConnectorService, ConnectorTarget, EstablishedClientConnection, MaybeProxied,
            MaybeProxiedConnector, ProxiedRoute, ProxyRoute,
        },
        socket::opts::SocketOptions,
        stream::Socket as _,
        tls::ApplicationProtocol,
    },
    proxy::masque::connect_udp::{
        ConnectUdpSocket, ConnectUdpTarget, HttpConnectUdpProxyConnector, connect_udp_request,
        session_config, validate_connect_udp_response,
    },
    quic::{
        Connection, ConnectionError, DEFAULT_SOCKET_BUFFER_SIZE, Endpoint, NegotiatedTlsParameters,
        ServerConfig, TransportConfig,
        client::{QuicConnector, QuicEndpointConnector, SharedQuicEndpoint},
        proto::capture::CaptureLimits,
        tls::{BoringTlsProvider, TlsOptions},
    },
    tls::{
        SecureTransport,
        boring::client::{TlsConnector, TlsConnectorData, tls_connect},
        client::{ClientHello, ClientHelloExtension},
    },
    ua::{
        UserAgentKind,
        profile::{
            format::archive::{ProfileArchiveLimits, load_profile_archive_snapshot},
            selection::database::UserAgentDatabase,
        },
    },
    udp::{
        DatagramSenderExt as _, DatagramSocket as _, DatagramSocketExt as _, SendDatagram,
        UdpPacketSocket, UdpSocketConfig, proxy::UdpConnector,
    },
};
use tokio::{net::UdpSocket, sync::mpsc};

use super::*;
use crate::cmd::send::{self, SendCommand};

/// A proxy started from `args` on loopback, sharing `shutdown`.
async fn proxy_with(shutdown: &Scope, args: &[&str]) -> std::net::SocketAddr {
    let bind = loopback_bind_address().to_string();
    let mut argv = vec!["test", "--bind", bind.as_str()];
    argv.extend_from_slice(args);
    let cli = TestCli::parse_from(argv);
    start_proxy(shutdown, cli.proxy).await.0
}

fn shutdown_pair() -> (tokio::sync::oneshot::Sender<()>, Scope) {
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown = Scope::new().with_signal(async move {
        _ = shutdown_rx.await;
    });
    (shutdown_tx, shutdown)
}

/// A loopback UDP server answering every datagram with the same payload.
async fn udp_echo() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            _ = socket.send_to(&buffer[..len], from).await;
        }
    });
    (address, task)
}

/// The CONNECT-UDP tunnels of a client to a MASQUE proxy with a self-signed certificate,
/// over HTTP/1.1 or HTTP/2 on TLS, or HTTP/3.
fn masque_tunnels()
-> impl ConnectorService<ConnectRequest, Connection = MaybeProxied<UdpPacketSocket, ConnectUdpSocket>>
+ Clone {
    let scope = WeakScope::detached();
    let tls = TlsClientConfig::default_http().with_server_verify(ServerVerifyMode::Disable);
    let h3 = Http3Connector::builder(scope.clone())
        .with_endpoints(SharedQuicEndpoint::managed(scope.clone()))
        .with_tls_config(tls.clone())
        .with_transport(masque_quic_transport())
        .build_lazy()
        .unwrap();
    let tls_over_tcp = TlsConnector::auto(TcpConnector::new()).with_base_config(tls);
    let http = HttpConnector::<_, ProxyRequestBody<Body>>::new(tls_over_tcp, scope.clone())
        .with_http3_connector(h3);
    MaybeProxiedConnector::new(
        UdpConnector::new(),
        HttpConnectUdpProxyConnector::new(http, scope),
        ProxiedRoute::new(),
    )
}

fn with_version(proxy: &str, version: Version) -> ProxyAddress {
    let mut proxy = proxy.parse::<ProxyAddress>().unwrap();
    let ProxyProtocol::Http {
        version: pinned, ..
    } = &mut proxy.protocol
    else {
        panic!("a MASQUE proxy speaks HTTP");
    };
    *pinned = Some(version);
    proxy
}

/// A CONNECT-UDP tunnel to `target` through `proxy` over `version`.
async fn tunnel(
    proxy: &str,
    target: std::net::SocketAddr,
    version: Version,
) -> Result<ConnectUdpSocket, BoxError> {
    let request = ConnectRequest::new(HostWithPort::from(target));
    request
        .extensions
        .insert(ProxyRoute::Proxy(with_version(proxy, version)));
    let EstablishedClientConnection { conn, .. } =
        timeout(Duration::from_secs(10), masque_tunnels().connect(request)).await??;
    match conn {
        MaybeProxied::Proxied { conn: socket } => Ok(socket),
        MaybeProxied::Direct { .. } => Err(BoxError::from_static_str("not tunneled")),
    }
}

async fn echo(socket: &mut ConnectUdpSocket, payload: &[u8]) {
    let peer = socket.peer_addr().unwrap();
    socket
        .create_sender()
        .send(SendDatagram::new(peer, payload))
        .await
        .unwrap();
    let mut buffer = vec![0; 2048];
    let metadata = timeout(Duration::from_secs(5), socket.recv(&mut buffer))
        .await
        .expect("echo within 5s")
        .unwrap();
    assert_eq!(&buffer[..metadata.len], payload);
}

const VERSIONS: [Version; 3] = [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3];

/// Outer authentication belongs to the front CONNECT. The requests decoded
/// inside that tunnel have an independent proxy-auth exchange, without MASQUE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mitm_preserves_inner_http_proxy_credentials_and_challenges() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind_address(SocketAddress::local_ipv4(0), WeakScope::detached()).await.unwrap();
        let own = listener.local_addr().unwrap();
        let (seen, mut requests) = mpsc::unbounded_channel();
        let inner = HttpServer::auto(WeakScope::detached()).service(service_fn(move |request: Request| {
            let credential = request.headers().get(header::PROXY_AUTHORIZATION).cloned();
            seen.send(credential.clone()).unwrap();
            async move {
                let mut response = Response::new(Body::from("inner proxy"));
                if credential.as_ref().map(HeaderValue::as_bytes) != Some(b"Basic aW5uZXI6c2VjcmV0".as_slice()) {
                    *response.status_mut() = StatusCode::PROXY_AUTHENTICATION_REQUIRED;
                    response.headers_mut().insert(header::PROXY_AUTHENTICATE, HeaderValue::from_static("Basic realm=inner"));
                }
                Ok::<_, Infallible>(response)
            }
        }));
        let tls = TlsServerConfig::new().try_with_generated_server_auth(GeneratedServerAuthConfig::default()).unwrap().with_alpn_http_auto();
        let origin = tokio::spawn(listener.serve(TlsAcceptorService::new(tls, inner, false)));
        let (shutdown_tx, shutdown) = shutdown_pair();
        let front = proxy_with(&shutdown, &["--mitm", "--proxy-auth", "outer:x"]).await;
        for version in [Version::HTTP_11, Version::HTTP_2] {
            for credential in [None, Some("Basic aW5uZXI6d3Jvbmc="), Some("Basic aW5uZXI6c2VjcmV0")] {
                let mut stream = tokio::net::TcpStream::connect(front).await.unwrap();
                stream.write_all(format!("CONNECT {own} HTTP/1.1\r\nHost: {own}\r\nProxy-Authorization: Basic b3V0ZXI6eA==\r\n\r\n").as_bytes()).await.unwrap();
                assert!(read_raw_http_head(&mut stream).await.starts_with("HTTP/1.1 200"));
                let tls = TlsClientConfig::new().with_server_verify(ServerVerifyMode::Disable)
                    .with_server_name(Domain::from_static("localhost"))
                    .with_alpn([if version == Version::HTTP_2 { ApplicationProtocol::HTTP_2 } else { ApplicationProtocol::HTTP_11 }].into_iter().collect());
                let stream = tls_connect(ServiceInput::new(stream), Some(TlsConnectorData::try_from(&tls).unwrap())).await.unwrap();
                let mut request = Request::get("http://destination.example/resource").version(version).body(Body::empty()).unwrap();
                request.extensions().insert(TargetHttpVersion(version));
                if let Some(credential) = credential { request.headers_mut().insert(header::PROXY_AUTHORIZATION, HeaderValue::from_static(credential)); }
                let connection = http_connect::<_, _, Body>(stream, request, WeakScope::detached()).await.unwrap();
                let response = connection.conn.serve(connection.input).await.unwrap();
                assert_eq!(requests.recv().await.unwrap(), credential.map(HeaderValue::from_static), "outer credentials must never enter the inner exchange");
                if credential == Some("Basic aW5uZXI6c2VjcmV0") {
                    assert_eq!(response.status(), StatusCode::OK);
                } else {
                    assert_eq!(response.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
                    assert_eq!(response.headers().get(header::PROXY_AUTHENTICATE).unwrap(), "Basic realm=inner");
                }
                assert_eq!(response.into_body().collect().await.unwrap().to_bytes(), "inner proxy");
            }
        }
        shutdown_proxy(shutdown_tx, shutdown).await;
        origin.abort();
    }).await.unwrap();
}

/// The inner proxy has independent credentials and an arbitrary URI template.
/// The front accepts the outer CONNECT/CONNECT-UDP, then intercepts TLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mitm_relays_a_clients_own_authenticated_masque_session() {
    let (target, echo_task) = udp_echo().await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    let own = proxy_with(
        &shutdown,
        &[
            "--protocol",
            "masque",
            "--masque-allow-private",
            "--proxy-auth",
            "inner:secret",
            "--masque-template",
            "/custom{?target_host,target_port}",
        ],
    )
    .await;
    let front = proxy_with(
        &shutdown,
        &[
            "--protocol",
            "masque",
            "--masque-allow-private",
            "--mitm",
            "--proxy-auth",
            "outer:x",
        ],
    )
    .await;
    let front_tcp = proxy_with(
        &shutdown,
        &["--protocol", "http", "--mitm", "--proxy-auth", "outer:x"],
    )
    .await;
    for version in VERSIONS {
        for (credential, malformed) in [
            ("inner:wrong", false),
            ("inner:secret", false),
            ("inner:secret", true),
        ] {
            let proxy = format!(
                "h3://{credential}@localhost:{}/custom{{?target_host,target_port}}",
                own.port()
            )
            .parse()
            .unwrap();
            let target_spec = ConnectUdpTarget::new(
                Host::from(target.ip()),
                std::num::NonZeroU16::new(target.port()).unwrap(),
            );
            let mut request = connect_udp_request(&proxy, &target_spec, version).unwrap();
            request.headers_mut().insert(
                rama::http::header::PROXY_AUTHORIZATION,
                if credential == "inner:secret" {
                    "Basic aW5uZXI6c2VjcmV0"
                } else {
                    "Basic aW5uZXI6d3Jvbmc="
                }
                .parse()
                .unwrap(),
            );
            if malformed {
                request.headers_mut().insert(
                    rama::http::header::CONTENT_LENGTH,
                    HeaderValue::from_static("0"),
                );
            }
            request.extensions().insert(HttpDatagrams);
            request.extensions().insert(TargetHttpVersion(version));
            let tls = TlsClientConfig::new()
                .with_server_verify(ServerVerifyMode::Disable)
                .with_server_name(Domain::from_static("localhost"));
            let mut endpoint = None;
            let mut driver = None;
            let response = if version == Version::HTTP_3 {
                let socket = tunnel(&format!("h3+udp://outer:x@{front}"), own, Version::HTTP_3)
                    .await
                    .unwrap();
                let ep = Endpoint::build(WeakScope::detached())
                    .with_datagram_socket(socket)
                    .unwrap();
                let mut config = rama::quic::ClientConfig::try_from_rama_tls_with_provider(
                    &tls.with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect()),
                    TlsOptions::default(),
                    &BoringTlsProvider::new(),
                )
                .unwrap();
                config.set_transport_config(Arc::new(masque_quic_transport()));
                let connection = ep
                    .connect_with(config, own, "localhost")
                    .unwrap()
                    .await
                    .unwrap();
                let (mut client, task) = client::handshake::<Body, _>(
                    connection,
                    H3Config::default(),
                    WeakScope::detached(),
                )
                .unwrap();
                driver = Some(tokio::spawn(task.run()));
                endpoint = Some(ep);
                client.send_request(request).await.unwrap().map(Body::new)
            } else {
                let mut stream = tokio::net::TcpStream::connect(front_tcp).await.unwrap();
                stream
                    .write_all(format!("CONNECT {own} HTTP/1.1\r\nHost: {own}\r\nProxy-Authorization: Basic b3V0ZXI6eA==\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                assert!(
                    read_raw_http_head(&mut stream)
                        .await
                        .starts_with("HTTP/1.1 200")
                );
                let tls = tls.with_alpn(
                    [if version == Version::HTTP_2 {
                        ApplicationProtocol::HTTP_2
                    } else {
                        ApplicationProtocol::HTTP_11
                    }]
                    .into_iter()
                    .collect(),
                );
                let stream = tls_connect(
                    ServiceInput::new(stream),
                    Some(TlsConnectorData::try_from(&tls).unwrap()),
                )
                .await
                .unwrap();
                let connection = http_connect::<_, _, Body>(stream, request, WeakScope::detached())
                    .await
                    .unwrap();
                connection.conn.serve(connection.input).await.unwrap()
            };
            if malformed {
                assert_eq!(
                    response.status(),
                    StatusCode::BAD_REQUEST,
                    "{version:?}: inner request error must be preserved"
                );
            } else if credential == "inner:wrong" {
                assert_eq!(
                    response.status(),
                    StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                    "{version:?}"
                );
                assert!(
                    response
                        .headers()
                        .contains_key(rama::http::header::PROXY_AUTHENTICATE),
                    "inner challenge survives interception"
                );
            } else {
                if let Err(error) = validate_connect_udp_response(version, &response) {
                    let headers = response.headers().clone();
                    let body = response.into_body().collect().await.unwrap().to_bytes();
                    panic!("{version:?}: {error:?}; headers={headers:?}; body={body:?}");
                }
                let mut socket = ConnectUdpSocket::new(
                    &Scope::new(),
                    HttpDatagramSession::with_config(
                        handle_upgrade(&response).await.unwrap(),
                        session_config(),
                    ),
                    SocketAddress::local_ipv4(0),
                    target.into(),
                    Default::default(),
                );
                echo(&mut socket, b"client's own authenticated tunnel").await;
            }
            if let Some(endpoint) = endpoint {
                endpoint.close(0u32, b"done");
                endpoint.shutdown().await;
            }
            if let Some(driver) = driver {
                driver.abort();
            }
        }
    }
    shutdown_proxy(shutdown_tx, shutdown).await;
    echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_egress_through_a_masque_upstream_uses_connect_with_its_credential() {
    let (origin, origin_task) = spawn_credential_reporting_origin().await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    // The MASQUE vendor's TCP side: an HTTPS proxy requiring its own credential.
    let upstream = proxy_with(
        &shutdown,
        &["--protocol", "https", "--proxy-auth", "vendor:secret"],
    )
    .await;

    for (credential, works) in [("vendor:secret", true), ("vendor:wrong", false)] {
        let upstream_arg = format!("h2://{credential}@{upstream}");
        let front = proxy_with(
            &shutdown,
            &[
                "--protocol",
                "http",
                "--upstream-proxy",
                upstream_arg.as_str(),
                "--upstream-proxy-insecure",
            ],
        )
        .await;
        for tunnel in [false, true] {
            let label = format!("{credential} tunnel={tunnel}");
            match fetch(origin, &format!("http://{front}"), tunnel).await {
                Ok((status, body)) if works => {
                    assert_eq!(status, StatusCode::OK, "{label}");
                    assert_eq!(body, "no credential", "{label}");
                }
                Ok((status, _)) => assert!(!status.is_success(), "{label}: {status}"),
                Err(error) => assert!(!works, "{label}: {error:?}"),
            }
        }
    }

    shutdown_proxy(shutdown_tx, shutdown).await;
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_egress_through_an_http3_masque_upstream_uses_connect_with_its_credential() {
    let (origin, origin_task) = spawn_credential_reporting_origin().await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    let upstream = proxy_with(
        &shutdown,
        &["--protocol", "masque", "--proxy-auth", "vendor:secret"],
    )
    .await;
    for (credential, works) in [("vendor:secret", true), ("vendor:wrong", false)] {
        let upstream_arg = format!("h3+udp://{credential}@{upstream}");
        let front = proxy_with(
            &shutdown,
            &[
                "--protocol",
                "http",
                "--upstream-proxy",
                upstream_arg.as_str(),
                "--upstream-proxy-insecure",
            ],
        )
        .await;
        for tunnel in [false, true] {
            let label = format!("{credential} tunnel={tunnel}");
            match fetch(origin, &format!("http://{front}"), tunnel).await {
                Ok((status, body)) if works => {
                    assert_eq!(status, StatusCode::OK, "{label}");
                    assert_eq!(body, "no credential", "{label}");
                }
                Ok((status, _)) => assert!(!status.is_success(), "{label}: {status}"),
                Err(error) => assert!(!works, "{label}: {error:?}"),
            }
        }
    }

    shutdown_proxy(shutdown_tx, shutdown).await;
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masque_ingress_tunnels_udp_on_every_carrier_and_tcp_with_connect() {
    let (target, echo_task) = udp_echo().await;
    let (origin, origin_task) = spawn_credential_reporting_origin().await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    let proxy = proxy_with(
        &shutdown,
        &["--protocol", "masque", "--masque-allow-private"],
    )
    .await;
    let address = format!("h3+udp://{proxy}");
    for version in VERSIONS {
        let mut socket = tunnel(&address, target, version)
            .await
            .unwrap_or_else(|error| panic!("{version:?}: {error:?}"));
        echo(&mut socket, b"through the MASQUE ingress").await;
    }
    // TCP on the same route: ordinary CONNECT.
    let (status, body) = fetch(origin, &address, true).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "no credential");

    shutdown_proxy(shutdown_tx, shutdown).await;
    echo_task.abort();
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masque_ingress_refuses_private_targets_by_default() {
    let (target, echo_task) = udp_echo().await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    let proxy = proxy_with(&shutdown, &["--protocol", "masque"]).await;
    for version in VERSIONS {
        let error = tunnel(&format!("h3+udp://{proxy}"), target, version)
            .await
            .unwrap_err();
        assert!(
            format!("{error:?}").contains("refused"),
            "{version:?}: {error:?}"
        );
    }
    shutdown_proxy(shutdown_tx, shutdown).await;
    echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masque_tunnels_select_connect_udp_and_connect() {
    let (target, echo_task) = udp_echo().await;
    let (origin, origin_task) = spawn_credential_reporting_origin().await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    let udp_only = proxy_with(
        &shutdown,
        &[
            "--protocol",
            "masque",
            "--masque-allow-private",
            "--masque-tunnels",
            "connect-udp",
        ],
    )
    .await;
    let tcp_only = proxy_with(
        &shutdown,
        &[
            "--protocol",
            "masque",
            "--masque-allow-private",
            "--masque-tunnels",
            "connect",
        ],
    )
    .await;
    for version in VERSIONS {
        let mut socket = tunnel(&format!("h3+udp://{udp_only}"), target, version)
            .await
            .unwrap();
        echo(&mut socket, b"udp allowed").await;
        tunnel(&format!("h3+udp://{tcp_only}"), target, version)
            .await
            .unwrap_err();
    }
    fetch(origin, &format!("h3://{udp_only}"), true)
        .await
        .unwrap_err();
    let (status, _) = fetch(origin, &format!("h3://{tcp_only}"), true)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);

    shutdown_proxy(shutdown_tx, shutdown).await;
    echo_task.abort();
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masque_ingress_requires_the_proxy_credential() {
    let (target, echo_task) = udp_echo().await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    let proxy = proxy_with(
        &shutdown,
        &[
            "--protocol",
            "masque",
            "--masque-allow-private",
            "--proxy-auth",
            "john:secret",
        ],
    )
    .await;
    for version in VERSIONS {
        for credential in ["", "john:wrong@"] {
            let error = tunnel(&format!("h3+udp://{credential}{proxy}"), target, version)
                .await
                .unwrap_err();
            assert!(
                format!("{error:?}").contains("407"),
                "{version:?} {credential:?}: {error:?}"
            );
        }
        let mut socket = tunnel(&format!("h3+udp://john:secret@{proxy}"), target, version)
            .await
            .unwrap();
        echo(&mut socket, b"authorized").await;
    }
    shutdown_proxy(shutdown_tx, shutdown).await;
    echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dedicated_masque_bind_serves_its_custom_template_in_both_proxy_forms() {
    let (target, echo_task) = udp_echo().await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    let cli = TestCli::parse_from([
        "test",
        "--masque-bind",
        "127.0.0.1:0",
        "--masque-allow-private",
        "--masque-template",
        "/masque?h={target_host}&p={target_port}",
    ]);
    let (proxy, _) = start_proxy(&shutdown, cli.proxy).await;
    let template = "/masque?h={target_host}&p={target_port}";
    for version in VERSIONS {
        for scheme in ["h3", "https"] {
            let mut socket = tunnel(&format!("{scheme}://{proxy}{template}"), target, version)
                .await
                .unwrap_or_else(|error| panic!("{scheme} {version:?}: {error:?}"));
            echo(&mut socket, b"custom template").await;
        }
        // The default template is not this proxy's.
        tunnel(&format!("h3+udp://{proxy}"), target, version)
            .await
            .unwrap_err();
    }
    shutdown_proxy(shutdown_tx, shutdown).await;
    echo_task.abort();
}

#[test]
fn an_invalid_masque_template_is_refused_at_startup() {
    TestCli::try_parse_from(["test", "--masque-template", "/masque/{target_host}"]).unwrap_err();
    let cli = TestCli::parse_from([
        "test",
        "--masque-template",
        "/masque/{target_host}/{target_port}/",
    ]);
    assert!(cli.proxy.masque_template.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masque_ingress_chains_udp_to_a_masque_upstream_and_never_bypasses_another() {
    let (target, echo_task) = udp_echo().await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    let upstream = proxy_with(
        &shutdown,
        &[
            "--protocol",
            "masque",
            "--masque-allow-private",
            "--proxy-auth",
            "vendor:secret",
        ],
    )
    .await;
    let upstream_arg = format!("h3+udp://vendor:secret@{upstream}");
    let front = proxy_with(
        &shutdown,
        &[
            "--protocol",
            "masque",
            "--masque-allow-private",
            "--upstream-proxy",
            upstream_arg.as_str(),
            "--upstream-proxy-insecure",
        ],
    )
    .await;
    for version in VERSIONS {
        let mut socket = tunnel(&format!("h3+udp://{front}"), target, version)
            .await
            .unwrap_or_else(|error| panic!("{version:?}: {error:?}"));
        echo(&mut socket, b"through two MASQUE proxies").await;
    }

    // The upstream's `https://` form with its template is a MASQUE upstream as well.
    let https_upstream = format!(
        "https://vendor:secret@{upstream}/.well-known/masque/udp/{{target_host}}/{{target_port}}/"
    );
    let front = proxy_with(
        &shutdown,
        &[
            "--protocol",
            "masque",
            "--masque-allow-private",
            "--upstream-proxy",
            https_upstream.as_str(),
            "--upstream-proxy-insecure",
        ],
    )
    .await;
    let mut socket = tunnel(&format!("h3+udp://{front}"), target, Version::HTTP_3)
        .await
        .unwrap();
    echo(&mut socket, b"through an https template upstream").await;

    // An upstream that cannot carry UDP refuses CONNECT-UDP instead of going direct.
    for upstream in [format!("http://{upstream}"), format!("socks5://{upstream}")] {
        let front = proxy_with(
            &shutdown,
            &[
                "--protocol",
                "masque",
                "--masque-allow-private",
                "--upstream-proxy",
                upstream.as_str(),
            ],
        )
        .await;
        for version in VERSIONS {
            tunnel(&format!("h3+udp://{front}"), target, version)
                .await
                .unwrap_err();
        }
    }

    shutdown_proxy(shutdown_tx, shutdown).await;
    echo_task.abort();
}

/// An HTTP/3 origin on every loopback address, answering every request; with its endpoint.
async fn h3_origin() -> (u16, Endpoint) {
    let (port, endpoint, _connections) = h3_origin_reporting_connections().await;
    (port, endpoint)
}

/// [`h3_origin`], reporting each connection: `None` once accepted, then why it closed.
async fn h3_origin_reporting_connections() -> (
    u16,
    Endpoint,
    mpsc::UnboundedReceiver<Option<ConnectionError>>,
) {
    let tls = TlsServerConfig::new()
        .try_with_generated_server_auth(GeneratedServerAuthConfig::default())
        .unwrap();
    let endpoint = bind_dual_stack_http3(&tls).await;
    let port = endpoint.local_addr().unwrap().port();
    let h3 = HttpServer::new_http3(WeakScope::detached()).service(service_fn(
        async |_request: Request| Ok::<_, Infallible>(Response::new(Body::from("h3 origin"))),
    ));
    let (report, connections) = mpsc::unbounded_channel();
    tokio::spawn(endpoint.clone().serve(
        WeakScope::detached(),
        service_fn(move |connection: Connection| {
            let report = report.clone();
            let h3 = h3.clone();
            async move {
                _ = report.send(None);
                let watched = connection.clone();
                tokio::spawn(async move { report.send(Some(watched.closed().await)) });
                h3.serve(connection).await
            }
        }),
    ));
    (port, endpoint, connections)
}

/// An HTTP/3 endpoint on `[::]` that also takes IPv4, capturing each client's first flight:
/// dual-stack is not the platform default everywhere (Windows), and the tests reach the origin
/// over both families.
async fn bind_dual_stack_http3(tls: &TlsServerConfig) -> Endpoint {
    let tls = tls
        .clone()
        .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
    let mut transport = TransportConfig::default();
    H3Config::default()
        .configure_transport(&mut transport)
        .unwrap();
    let mut config = ServerConfig::try_from_rama_tls_with_provider(
        &tls,
        TlsOptions::default(),
        &BoringTlsProvider::new(),
    )
    .unwrap();
    config.set_transport_config(Arc::new(transport));
    config.set_capture(CaptureLimits::default());
    let socket = UdpSocketConfig::default().with_min_buffer_size(DEFAULT_SOCKET_BUFFER_SIZE);
    let options = SocketOptions {
        only_v6: Some(false),
        ..socket.socket_options().clone()
    };
    Endpoint::build(WeakScope::detached())
        .with_server_config(config)
        .bind_address_with_socket_config(
            SocketAddress::default_ipv6(0),
            socket.with_socket_options(options),
        )
        .await
        .unwrap()
}

/// The QUIC endpoints of a client whose MASQUE routes tunnel through CONNECT-UDP.
fn tunneling_endpoints() -> QuicEndpointConnector<
    impl ConnectorService<ConnectRequest, Connection = MaybeProxied<UdpPacketSocket, ConnectUdpSocket>>,
> {
    QuicEndpointConnector::new(masque_tunnels(), WeakScope::detached())
}

/// A QUIC connection to the origin, directly or through `proxy`, keeping the peer's chain.
async fn origin_connection(port: u16, proxy: Option<&str>) -> Connection {
    let tls = TlsClientConfig::new()
        .with_server_verify(ServerVerifyMode::Disable)
        .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect())
        .with_store_server_cert_chain(true);
    let request = ConnectRequest::new(HostWithPort::localhost_domain_with_port(port));
    let established = if let Some(proxy) = proxy {
        request
            .extensions
            .insert(ProxyRoute::Proxy(proxy.parse().unwrap()));
        QuicConnector::new(
            tunneling_endpoints(),
            tls,
            Arc::new(BoringTlsProvider::new()),
        )
        .serve(request)
        .await
    } else {
        request
            .extensions
            .insert(ConnectorTarget(HostWithPort::local_ipv4(port)));
        QuicConnector::new(
            SharedQuicEndpoint::managed(WeakScope::detached()),
            tls,
            Arc::new(BoringTlsProvider::new()),
        )
        .serve(request)
        .await
    };
    established.unwrap().conn
}

/// The leaf certificate the client sees for the origin, directly or through `proxy`.
async fn origin_leaf(port: u16, proxy: Option<&str>) -> Vec<u8> {
    let connection = origin_connection(port, proxy).await;
    let leaf = connection
        .extensions()
        .get_ref::<NegotiatedTlsParameters>()
        .and_then(|tls| tls.peer_certificate_chain.as_ref())
        .and_then(|chain| chain.first())
        .unwrap()
        .to_vec();
    connection.close(0u32, b"done");
    leaf
}

/// A default client which trusts the self-signed test servers, origin and proxy alike.
fn insecure_client() -> impl Service<Request, Output = Response, Error = OpaqueError> {
    let scope = WeakScope::detached();
    let tls = TlsClientConfig::default_http().with_server_verify(ServerVerifyMode::Disable);
    EasyHttpWebClient::connector_builder(scope.clone())
        .with_default_transport_connector()
        .with_default_dns_connector()
        .with_proxy_support(ProxyConnector::default_using_tls(scope, tls.clone()))
        .with_tls_support_using_boringssl(tls)
        .with_default_http_connector()
        .with_default_connection_pool()
        .build_client()
}

/// GET the origin over HTTP/3 through `proxy`.
async fn h3_get_through(port: u16, proxy: &str) -> Bytes {
    let client = insecure_client();
    let request = Request::builder()
        .version(Version::HTTP_3)
        .uri(format!("https://localhost:{port}/"))
        .body(Body::empty())
        .unwrap();
    request
        .extensions()
        .insert(ProxyRoute::Proxy(proxy.parse().unwrap()));
    request
        .extensions()
        .insert(TargetHttpVersion(Version::HTTP_3));
    let response = timeout(Duration::from_secs(10), client.serve(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap().to_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mitm_terminates_tunneled_quic_in_scope_and_forwards_the_rest_untouched() {
    let (port, origin) = h3_origin().await;
    let direct = origin_leaf(port, None).await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    let upstream = proxy_with(
        &shutdown,
        &["--protocol", "masque", "--masque-allow-private"],
    )
    .await;
    let upstream = format!("h3+udp://{upstream}");
    for (args, intercepted) in [
        (&["--masque-allow-private"][..], false),
        (&["--masque-allow-private", "--mitm"][..], true),
        (
            &[
                "--masque-allow-private",
                "--mitm",
                "--mitm-deny",
                "localhost",
            ][..],
            false,
        ),
        (
            &[
                "--masque-allow-private",
                "--mitm",
                "--mitm-allow",
                "other.example",
            ][..],
            false,
        ),
        (
            &[
                "--masque-allow-private",
                "--mitm",
                "--mitm-allow",
                "localhost",
            ][..],
            true,
        ),
        // MITM egress: the terminated connection leaves through a MASQUE upstream.
        (
            &[
                "--masque-allow-private",
                "--mitm",
                "--upstream-proxy",
                upstream.as_str(),
                "--upstream-proxy-insecure",
            ][..],
            true,
        ),
    ] {
        let mut argv = vec!["--protocol", "masque"];
        argv.extend_from_slice(args);
        let proxy = format!("h3+udp://{}", proxy_with(&shutdown, &argv).await);
        let leaf = origin_leaf(port, Some(&proxy)).await;
        assert_eq!(leaf != direct, intercepted, "{args:?}");
        assert_eq!(h3_get_through(port, &proxy).await, "h3 origin", "{args:?}");
    }
    shutdown_proxy(shutdown_tx, shutdown).await;
    origin.close(0u32, b"done");
}

/// GET of an inspector API `path`, as JSON or the raw body.
async fn inspector_get(inspector: std::net::SocketAddr, path: &str) -> Bytes {
    let response = EasyHttpWebClient::default()
        .serve(dashboard_request(
            Request::builder()
                .uri(format!("http://{inspector}{path}"))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        status.is_success(),
        "{status}: {}",
        String::from_utf8_lossy(&body)
    );
    body
}

/// Id of the `user_agent` capture once replayable: its request end can trail the response.
async fn completed_capture_id(inspector: std::net::SocketAddr, user_agent: &str) -> u64 {
    let client = EasyHttpWebClient::default();
    timeout(Duration::from_secs(10), async {
        loop {
            let view: serde_json::Value =
                serde_json::from_slice(&inspector_get(inspector, "/api/captures").await).unwrap();
            let id = view["exchanges"]
                .as_array()
                .unwrap()
                .iter()
                .find(|exchange| exchange["user_agent"] == user_agent)
                .map(|exchange| exchange["id"].as_u64().unwrap());
            if let Some(id) = id {
                // The cURL export reads the capture as a replay does.
                let response = client
                    .serve(dashboard_request(
                        Request::builder()
                            .uri(format!("http://{inspector}/api/capture/{id}/curl"))
                            .body(Body::empty())
                            .unwrap(),
                    ))
                    .await
                    .unwrap();
                if response.status().is_success() {
                    return id;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the inspector recorded the request to its end")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mitm_inspector_records_and_exports_tunneled_http3_with_its_quic_hello() {
    let (port, origin) = h3_origin().await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    let bind = loopback_bind_address().to_string();
    let cli = TestCli::parse_from([
        "test",
        "--bind",
        bind.as_str(),
        "--protocol",
        "masque",
        "--masque-allow-private",
        "--mitm",
    ]);
    let (proxy, inspector) = start_proxy(&shutdown, cli.proxy).await;
    let inspector = inspector.unwrap();

    let client = insecure_client();
    let request = Request::builder()
        .version(Version::HTTP_3)
        .uri(format!("https://localhost:{port}/"))
        .header("user-agent", "tunneled-h3/1")
        .body(Body::empty())
        .unwrap();
    request.extensions().insert(ProxyRoute::Proxy(
        format!("h3+udp://{proxy}").parse().unwrap(),
    ));
    request
        .extensions()
        .insert(TargetHttpVersion(Version::HTTP_3));
    let response = timeout(Duration::from_secs(10), client.serve(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap();

    let id = completed_capture_id(inspector, "tunneled-h3/1").await;
    let archive = inspector_get(inspector, &format!("/api/profiles.json?ids={id}")).await;
    let profiles =
        load_profile_archive_snapshot(&archive, false, ProfileArchiveLimits::default()).unwrap();
    assert_eq!(profiles.len(), 1);
    let components = &profiles[0].analysis.components;
    assert!(components.quic.is_some());
    assert!(components.tls_quic.is_some());
    assert!(components.h3.is_some());
    assert!(components.tls_tcp.is_none());

    shutdown_proxy(shutdown_tx, shutdown).await;
    origin.close(0u32, b"done");
}

/// [`h3_origin`], reporting the version of every request it answers and the ClientHello of
/// the connection that carried it.
async fn h3_origin_reporting_hellos() -> (
    u16,
    Endpoint,
    mpsc::UnboundedReceiver<(Version, ClientHello)>,
) {
    let tls = TlsServerConfig::new()
        .try_with_generated_server_auth(GeneratedServerAuthConfig::default())
        .unwrap();
    let endpoint = bind_dual_stack_http3(&tls).await;
    let port = endpoint.local_addr().unwrap().port();
    let (reports_tx, reports) = mpsc::unbounded_channel();
    let h3 = HttpServer::new_http3(WeakScope::detached()).service(service_fn(
        move |request: Request| {
            let hello = request
                .extensions()
                .get_ref::<SecureTransport>()
                .and_then(SecureTransport::client_hello)
                .cloned()
                .expect("the origin captures every ClientHello");
            _ = reports_tx.send((request.version(), hello));
            async move { Ok::<_, Infallible>(Response::new(Body::from("h3 origin"))) }
        },
    ));
    tokio::spawn(endpoint.clone().serve(
        WeakScope::detached(),
        service_fn(move |connection: Connection| {
            let h3 = h3.clone();
            async move { h3.serve(connection).await }
        }),
    ));
    (port, endpoint, reports)
}

/// The ClientHello of the next request the origin answers, which must be HTTP/3.
async fn next_h3_hello(
    reports: &mut mpsc::UnboundedReceiver<(Version, ClientHello)>,
) -> ClientHello {
    let (version, hello) = reports.recv().await.unwrap();
    assert_eq!(version, Version::HTTP_3);
    hello
}

/// What a ClientHello offers that the native engine controls: cipher suites (GREASE included),
/// extensions in order, and the supported groups and ALPN values.
fn offer(hello: &ClientHello) -> Vec<String> {
    let mut offer = vec![format!("{:?}", hello.cipher_suites())];
    for extension in hello.extensions() {
        offer.push(match extension {
            ClientHelloExtension::SupportedGroups(_)
            | ClientHelloExtension::ApplicationLayerProtocolNegotiation(_) => {
                format!("{extension:?}")
            }
            other => format!("{:?}", other.id()),
        });
    }
    offer
}

/// `rama send` itself, as a command line.
#[derive(clap::Parser)]
struct SendCli {
    #[command(flatten)]
    send: SendCommand,
}

/// Run `rama send` with `args`, writing the response under `output`.
async fn rama_send(output: &rama::utils::fs::TempDir, args: &[&str]) {
    let output = output.path().join("response.out").display().to_string();
    let mut argv = vec!["rama-send-test", "--output", output.as_str()];
    argv.extend_from_slice(args);
    timeout(
        Duration::from_secs(10),
        send::run(SendCli::parse_from(argv).send),
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mitm_replay_offers_the_captured_quic_client_hello_of_an_emulated_browser() {
    // A Chromium profile with a recorded QUIC ClientHello, so BoringSSL can reproduce it.
    let database = UserAgentDatabase::try_embedded().unwrap();
    let user_agent = database
        .iter_ua_str()
        .filter(|ua| {
            database.get_exact_header_str(ua).any(|profile| {
                profile.ua_kind == Some(UserAgentKind::Chromium)
                    && !profile.recorded_quic_client_hellos().is_empty()
            })
        })
        .min()
        .expect("an embedded Chromium profile with HTTP/3")
        .to_owned();
    let (port, origin, mut reports) = h3_origin_reporting_hellos().await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    let bind = loopback_bind_address().to_string();
    let cli = TestCli::parse_from([
        "test",
        "--bind",
        bind.as_str(),
        "--protocol",
        "masque",
        "--masque-allow-private",
        "--mitm",
    ]);
    let (proxy, inspector) = start_proxy(&shutdown, cli.proxy).await;
    let inspector = inspector.unwrap();
    let output = rama::utils::fs::tempdir().unwrap();
    let url = format!("https://localhost:{port}/");
    let proxy = format!("h3+udp://{proxy}");
    let user_agent_header = format!("User-Agent: {user_agent}");
    rama_send(
        &output,
        &[
            "--emulate",
            "--emulate-seed",
            "5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed",
            "--emulate-connection-key",
            "c0ec0ec0ec0ec0ec0ec0ec0ec0ec0ec0ec0ec0ec0ec0ec0ec0ec0ec0ec0ec0ec",
            "--emulate-request-key",
            "5e9a5e9a5e9a5e9a5e9a5e9a5e9a5e9a5e9a5e9a5e9a5e9a5e9a5e9a5e9a5e9a",
            "--http3",
            "--insecure",
            "--proxy-insecure",
            "--proxy",
            proxy.as_str(),
            "-H",
            user_agent_header.as_str(),
            url.as_str(),
        ],
    )
    .await;
    // Through the relay, the origin sees the client's hello as the relay mirrors it.
    let mirrored = next_h3_hello(&mut reports).await;

    let id = completed_capture_id(inspector, &user_agent).await;
    // The capture carries the client's TLS ClientHello over QUIC.
    let archive = inspector_get(inspector, &format!("/api/profiles.json?ids={id}")).await;
    let profiles =
        load_profile_archive_snapshot(&archive, false, ProfileArchiveLimits::default()).unwrap();
    assert!(profiles[0].analysis.components.tls_quic.is_some());

    let response = EasyHttpWebClient::default()
        .serve(dashboard_request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{inspector}/api/replay/{id}"))
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        ))
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        status.is_success(),
        "{status}: {}",
        String::from_utf8_lossy(&body)
    );
    let replayed = next_h3_hello(&mut reports).await;

    // Rama's own QUIC offer, as a replay that falls back would send it.
    rama_send(&output, &["--http3", "--insecure", url.as_str()]).await;
    let native = next_h3_hello(&mut reports).await;

    // The replay offers what the relay mirrored from the captured hello, GREASE included,
    // and not the native offer a fallback sends.
    assert_eq!(offer(&replayed), offer(&mirrored));
    assert_ne!(offer(&replayed), offer(&native));

    shutdown_proxy(shutdown_tx, shutdown).await;
    origin.close(0u32, b"done");
}

/// On shutdown, a connection MITM egress tunnels through a MASQUE upstream closes before the
/// connection to that upstream, so the origin learns of the close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mitm_egress_closes_its_tunneled_connection_before_the_upstream_one() {
    let (port, origin, mut connections) = h3_origin_reporting_connections().await;
    let (upstream_tx, upstream_shutdown) = shutdown_pair();
    let upstream = proxy_with(
        &upstream_shutdown,
        &["--protocol", "masque", "--masque-allow-private"],
    )
    .await;
    let upstream = format!("h3+udp://{upstream}");
    // Three runs: both closes start at the same shutdown, so a wrong order only races.
    for run in 0..3 {
        let (shutdown_tx, shutdown) = shutdown_pair();
        let front = proxy_with(
            &shutdown,
            &[
                "--protocol",
                "masque",
                "--masque-allow-private",
                "--mitm",
                "--upstream-proxy",
                upstream.as_str(),
                "--upstream-proxy-insecure",
            ],
        )
        .await;
        let front = format!("h3+udp://{front}");
        let client = origin_connection(port, Some(&front)).await;
        let accepted = timeout(Duration::from_secs(5), connections.recv()).await;
        assert!(
            matches!(accepted, Ok(Some(None))),
            "run {run}: {accepted:?}"
        );

        shutdown_proxy(shutdown_tx, shutdown).await;
        // Loaded CI runners take seconds; a lost close is never `ApplicationClosed`.
        let closed = timeout(Duration::from_secs(8), connections.recv()).await;
        assert!(
            matches!(
                closed,
                Ok(Some(Some(ConnectionError::ApplicationClosed(_))))
            ),
            "run {run}: {closed:?}"
        );
        drop(client);
    }
    shutdown_proxy(upstream_tx, upstream_shutdown).await;
    origin.close(0u32, b"done");
}

#[test]
fn masque_connections_outlive_a_quiet_tunnel() {
    // RFC 9298 §3.1: a tunnel's own idle close comes no sooner than two minutes.
    let idle = masque_quic_transport().get_max_idle_timeout().unwrap();
    assert!(idle > Duration::from_mins(2), "{idle:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "waits out QUIC's default idle timeout, nightly"]
async fn a_quiet_tunnel_resumes_after_the_default_quic_idle_timeout() {
    let (target, echo_task) = udp_echo().await;
    let (shutdown_tx, shutdown) = shutdown_pair();
    let upstream = proxy_with(
        &shutdown,
        &["--protocol", "masque", "--masque-allow-private"],
    )
    .await;
    let upstream_arg = format!("h3+udp://{upstream}");
    let front = proxy_with(
        &shutdown,
        &[
            "--protocol",
            "masque",
            "--masque-allow-private",
            "--upstream-proxy",
            upstream_arg.as_str(),
            "--upstream-proxy-insecure",
        ],
    )
    .await;
    let mut direct = tunnel(&upstream_arg, target, Version::HTTP_3)
        .await
        .unwrap();
    let mut chained = tunnel(&format!("h3+udp://{front}"), target, Version::HTTP_3)
        .await
        .unwrap();
    echo(&mut direct, b"before").await;
    echo(&mut chained, b"before").await;
    tokio::time::sleep(Duration::from_secs(35)).await;
    echo(&mut direct, b"after a quiet half minute").await;
    echo(&mut chained, b"after a quiet half minute").await;
    shutdown_proxy(shutdown_tx, shutdown).await;
    echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_shutdown_ends_live_tunnels() {
    let (target, echo_task) = udp_echo().await;
    let (port, origin) = h3_origin().await;
    for mitm in [false, true] {
        let (shutdown_tx, shutdown) = shutdown_pair();
        let mut args = vec!["--protocol", "masque", "--masque-allow-private"];
        if mitm {
            args.push("--mitm");
        }
        let proxy = format!("h3+udp://{}", proxy_with(&shutdown, &args).await);
        let mut tunnels = Vec::new();
        for version in VERSIONS {
            let mut socket = tunnel(&proxy, target, version).await.unwrap();
            echo(&mut socket, b"live").await;
            tunnels.push(socket);
        }
        // A tunneled QUIC connection, terminated under --mitm.
        let connection = origin_connection(port, Some(&proxy)).await;
        let started = std::time::Instant::now();
        shutdown_proxy(shutdown_tx, shutdown).await;
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "mitm={mitm}: {:?}",
            started.elapsed()
        );
        drop((tunnels, connection));
    }
    echo_task.abort();
    origin.close(0u32, b"done");
}

#[test]
fn held_and_reserved_ports_are_bind_conflicts() {
    let held = std::io::Error::from(std::io::ErrorKind::AddrInUse).context("bind");
    assert!(bind_conflict(&held));
    let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied).into();
    assert!(!bind_conflict(&denied));
    let excluded = std::io::Error::from_raw_os_error(10013).context("bind");
    assert_eq!(bind_conflict(&excluded), cfg!(target_os = "windows"));
}
