//! Real TCP/TLS coverage of protocol-independent alternative-service selection.

mod coalescing;
mod connect_aborts;
mod deployment;
#[cfg(feature = "boring")]
mod derived_tls;
mod discovery_outcomes;
mod dns_alpn;
#[cfg(all(feature = "boring", feature = "socks5"))]
mod ech_retry;
#[cfg(feature = "icap")]
mod icap_h3;
mod ip_policy;
#[cfg(all(
    feature = "boring",
    feature = "rustls",
    any(feature = "ring", feature = "aws-lc")
))]
mod mixed_tls;
mod pool_admission;
mod redirects;
mod websocket_pool;

use std::{
    collections::VecDeque,
    convert::Infallible,
    fmt::Debug,
    future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicIsize, AtomicUsize, Ordering},
    },
    time::Duration,
};

use parking_lot::Mutex;
#[cfg(all(feature = "rustls", any(feature = "ring", feature = "aws-lc")))]
use rama::quic::tls::rustls_tls_provider;
#[cfg(not(feature = "boring"))]
use rama::tls::rustls::{
    client::{RustlsClientConfigExt as _, TlsConnectorLayer},
    server::TlsAcceptorLayer,
};
use rama::{
    Layer, Service,
    bytes::Bytes,
    crypto::pki_types::CertificateDer,
    dns::client::DnsConnector,
    error::{BoxError, BoxErrorExt as _},
    extensions::{Extensions, ExtensionsRef},
    futures::{StreamExt as _, future::BoxFuture, stream},
    graceful::{Scope, WeakScope},
    http::{
        Body, HeaderMap, Method, Request, Response, StatusCode, Version,
        body::{Frame, util::BodyExt as _},
        client::{
            DefaultHttpWebClient, EasyHttpWebClient, Http3Connector, Http3Transport,
            HttpConnectorLayer, ProxyConnector, http_connect,
        },
        conn::{HttpOrigin, TargetHttpVersion},
        core::h3::{
            connection::Config as Http3Config,
            transport::{BoxedConnection, Connection as _},
        },
        header,
        layer::{
            alt_svc::{AltSvcCache, SendAltUsed},
            upgrade::{EagerHttpProxyConnector, UpgradeLayer},
        },
        matcher::MethodMatcher,
        proto::h2::{
            alt_svc::AltSvcSender,
            frame::{AltSvc as AltSvcFrame, StreamId},
        },
        server::HttpServer,
    },
    layer::MapInputLayer,
    net::{
        Protocol,
        address::{Domain, HostWithPort, ProxyAddress, SocketAddress},
        client::{
            ConnectRequest, ConnectorTarget, ProxyRoute, ProxyRoutes,
            pool::{ConnectionReuse, ReuseKey},
        },
        conn::MaxConcurrency,
        proxy::IoForwardService,
        tls::{ApplicationProtocol, ServerName},
    },
    quic::{
        ClientConfig, Endpoint, ServerConfig, TransportConfig,
        client::SharedQuicEndpoint,
        tls::{
            ClientConfigRequest, QuicClientConfigProvider, TlsConfigError, TlsOptions,
            acquire_cached_client_config,
        },
    },
    service::service_fn,
    tcp::{
        TcpStream,
        client::{TcpStreamConnector, service::TcpConnector},
        server::TcpListener,
    },
    tls::{
        KeyLogIntent, SecureTransport,
        client::{
            ClientAuth, ClientAuthData, NegotiatedTlsParameters, ServerVerifyMode, TlsClientConfig,
            TlsClientConfigProvider, TlsPoolId, TlsServerCertPin, TlsServerCertPins,
            TlsServerVerify, TlsStoreServerCertChain,
        },
        keylog::KeyLogSink,
        server::{GeneratedServerAuthConfig, ServerAuthData, TlsServerConfig},
    },
};
#[cfg(feature = "boring")]
use rama::{
    quic::tls::BoringTlsProvider,
    tls::boring::{
        client::{BoringClientConfigExt as _, TlsConnectorLayer},
        core::x509::{X509, store::X509StoreBuilder},
        server::TlsAcceptorLayer,
    },
};
use tokio::{
    net::{TcpListener as TokioTcpListener, UdpSocket},
    sync::{Notify, oneshot},
    task::{JoinHandle, spawn},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const TEST_TIMEOUT: Duration = Duration::from_secs(15);
// A loaded runner can take longer than the production 300 ms attempt budget
// to set up local TLS. Leave time for fallback inside the outer test timeout.
const LOCAL_ATTEMPT_TIMEOUT: Duration = TEST_TIMEOUT.checked_div(2).unwrap();

#[derive(Debug)]
struct Observation {
    version: Version,
    authority: String,
    sni: Option<String>,
    alpn: Vec<ApplicationProtocol>,
    alt_used: Option<String>,
    headers: HeaderMap,
    body: Bytes,
}

#[derive(Default)]
struct Reply {
    alt_svc_frame: Option<AltSvcFrame>,
    body: Option<Body>,
    status: StatusCode,
    headers: HeaderMap,
}

impl Reply {
    fn advertise(value: &str) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(header::ALT_SVC, value.parse().unwrap());
        Self {
            headers,
            ..Self::default()
        }
    }
}

struct Server {
    version: Version,
    endpoint: Option<Endpoint>,
    address: SocketAddr,
    accepted: Arc<AtomicUsize>,
    observations: Arc<Mutex<Vec<Observation>>>,
    replies: Arc<Mutex<VecDeque<Reply>>>,
    shutdown: Scope,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl Server {
    async fn start(auth: ServerAuthData, version: Version) -> Self {
        Self::start_with_alpn(auth, version, true).await
    }

    async fn start_with_alpn(auth: ServerAuthData, version: Version, advertise_alpn: bool) -> Self {
        let cancel = CancellationToken::new();
        let shutdown = Scope::new().with_signal(cancel.clone().cancelled_owned());
        let scope = shutdown.clone_weak();
        let observations = Arc::new(Mutex::new(Vec::new()));
        let replies = Arc::new(Mutex::new(VecDeque::<Reply>::new()));
        let accepted = Arc::new(AtomicUsize::new(0));
        let handler = service_fn({
            let observations = observations.clone();
            let replies = replies.clone();
            move |request: Request| {
                let observations = observations.clone();
                let replies = replies.clone();
                async move {
                    let alt_svc_sender = request.extensions().get_ref::<AltSvcSender>().cloned();
                    let observation = Observation {
                        version: request.version(),
                        authority: request
                            .uri()
                            .authority()
                            .map(|authority| authority.to_string())
                            .or_else(|| {
                                request
                                    .headers()
                                    .get(header::HOST)
                                    .map(|host| host.to_str().unwrap().to_owned())
                            })
                            .unwrap(),
                        sni: request
                            .extensions()
                            .get_ref::<SecureTransport>()
                            .and_then(|tls| tls.client_hello())
                            .and_then(|hello| hello.ext_server_name())
                            .map(ToString::to_string)
                            .or_else(|| {
                                request
                                    .extensions()
                                    .get_ref::<NegotiatedTlsParameters>()
                                    .and_then(|parameters| {
                                        parameters.server_name.as_ref().map(ToString::to_string)
                                    })
                            }),
                        alpn: request
                            .extensions()
                            .get_ref::<SecureTransport>()
                            .and_then(|tls| tls.client_hello())
                            .and_then(|hello| hello.ext_alpn())
                            .unwrap_or_default()
                            .to_vec(),
                        alt_used: request
                            .headers()
                            .get(header::ALT_USED)
                            .map(|value| value.to_str().unwrap().to_owned()),
                        headers: request.headers().clone(),
                        body: request.into_body().collect().await.unwrap().to_bytes(),
                    };
                    observations.lock().push(observation);
                    let reply = replies.lock().pop_front().unwrap_or_default();
                    if let Some(frame) = reply.alt_svc_frame {
                        alt_svc_sender
                            .expect("H2 server advertisement sender")
                            .try_send(frame)
                            .unwrap();
                    }
                    let mut response =
                        Response::new(reply.body.unwrap_or_else(|| Body::from("delivered")));
                    *response.status_mut() = reply.status;
                    *response.headers_mut() = reply.headers;
                    Ok::<_, Infallible>(response)
                }
            }
        });
        let config = TlsServerConfig::new().with_server_auth(auth);
        if version == Version::HTTP_3 {
            let config = config.with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
            let endpoint = Endpoint::build(scope.clone())
                .with_server_config(
                    ServerConfig::try_from_rama_tls(&config, TlsOptions::default()).unwrap(),
                )
                .bind_address(SocketAddress::local_ipv4(0))
                .await
                .unwrap();
            let address = endpoint.local_addr().unwrap();
            let task = spawn({
                let endpoint = endpoint.clone();
                let accepted = accepted.clone();
                let server = HttpServer::new_http3(scope.clone());
                async move {
                    while let Some(incoming) = endpoint.accept().await {
                        accepted.fetch_add(1, Ordering::SeqCst);
                        let server = server.clone();
                        let handler = handler.clone();
                        scope.try_hold().unwrap().into_spawn_task(async move {
                            if let Ok(connection) = incoming.await {
                                _ = server.serve(connection, handler).await;
                            }
                        });
                    }
                }
            });
            return Self {
                version,
                endpoint: Some(endpoint),
                address,
                accepted,
                observations,
                replies,
                shutdown,
                cancel,
                task,
            };
        }
        let listener = TcpListener::bind_address(SocketAddress::local_ipv4(0), scope.clone())
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let config = match version {
            Version::HTTP_11 if !advertise_alpn => config,
            Version::HTTP_11 => config.with_alpn_http_1(),
            Version::HTTP_2 => config.with_alpn_http_2(),
            _ => panic!("test server only supports HTTP/1.1 and HTTP/2"),
        };
        let mut http = HttpServer::auto(scope);
        http.h2_mut().set_alt_svc(true);
        let service = (
            MapInputLayer::new({
                let accepted = accepted.clone();
                move |input: TcpStream| {
                    accepted.fetch_add(1, Ordering::SeqCst);
                    input
                }
            }),
            TlsAcceptorLayer::new(config).with_store_client_hello(true),
        )
            .into_layer(http.service(handler));
        let task = spawn(listener.serve(service));
        Self {
            version,
            endpoint: None,
            address,
            accepted,
            observations,
            replies,
            shutdown,
            cancel,
            task,
        }
    }

    fn origin(&self) -> HttpOrigin {
        HttpOrigin::new(
            Protocol::HTTPS,
            HostWithPort::localhost_domain_with_port(self.address.port()),
        )
        .unwrap()
    }

    fn request(&self) -> Request {
        // Alt-Used is opt-in; these tests observe the alternative in use through it.
        let request = self.request_without_alt_used();
        request.extensions().insert(SendAltUsed::new());
        request
    }

    fn request_without_alt_used(&self) -> Request {
        Request::builder()
            .version(if self.version == Version::HTTP_3 {
                Version::HTTP_3
            } else {
                Version::HTTP_11
            })
            .method(Method::POST)
            .uri(format!(
                "https://localhost:{}/resource",
                self.address.port()
            ))
            .body(Body::from("dispatched once"))
            .unwrap()
    }

    fn reply(&self, reply: Reply) {
        self.replies.lock().push_back(reply);
    }

    fn request_count(&self) -> usize {
        self.observations.lock().len()
    }

    async fn close(self) {
        self.cancel.cancel();
        if let Some(endpoint) = self.endpoint {
            endpoint.close(0u32, b"done");
            timeout(TEST_TIMEOUT, endpoint.shutdown()).await.unwrap();
        }
        tokio::time::timeout(TEST_TIMEOUT, self.shutdown.join())
            .await
            .unwrap()
            .unwrap();
        self.task.await.unwrap();
    }
}

fn client(
    tls: TlsClientConfig,
    cache: AltSvcCache,
) -> impl Service<Request, Output = Response, Error: Debug> {
    client_with_attempt_timeout(tls, cache, Some(LOCAL_ATTEMPT_TIMEOUT))
}

fn client_with_attempt_timeout(
    tls: TlsClientConfig,
    cache: AltSvcCache,
    attempt_timeout: Option<Duration>,
) -> impl Service<Request, Output = Response, Error: Debug> {
    client_with_transport(tls, cache, attempt_timeout, ())
}

fn client_with_transport(
    tls: TlsClientConfig,
    cache: AltSvcCache,
    attempt_timeout: Option<Duration>,
    transport: impl TcpStreamConnector<Error: Into<BoxError>> + Clone,
) -> impl Service<Request, Output = Response, Error: Debug> {
    let builder = EasyHttpWebClient::connector_builder(WeakScope::detached())
        .with_custom_tcp_connector(TcpConnector::new().with_connector(transport.clone()))
        .with_default_dns_connector()
        .with_proxy_support(
            ProxyConnector::builder(WeakScope::detached())
                .with_custom_tcp_connector(TcpConnector::new().with_connector(transport))
                .with_default_dns_connector()
                .without_tls_support()
                .with_default_http_connector()
                .with_default_connection_pool()
                .with_http_connect()
                .with_http_forward()
                .build(),
        );
    #[cfg(feature = "boring")]
    let builder = builder.with_tls_support_using_boringssl(tls);
    #[cfg(not(feature = "boring"))]
    let builder = builder.with_tls_support_using_rustls(tls);
    // A stream-only client: an `h3` alternative service is not one it can use.
    builder
        .with_default_http_connector()
        .with_default_connection_pool()
        .with_alt_svc_cache(cache)
        .configure_http_service(|selector| {
            if let Some(timeout) = attempt_timeout {
                selector.set_attempt_timeout(timeout);
            }
        })
        .build_client()
}

async fn client_with_http3(
    tls: TlsClientConfig,
) -> (
    impl Service<Request, Output = Response, Error: Debug>,
    Endpoint,
) {
    client_with_http3_cache(tls, AltSvcCache::default()).await
}

async fn client_with_http3_cache(
    tls: TlsClientConfig,
    cache: AltSvcCache,
) -> (
    impl Service<Request, Output = Response, Error: Debug>,
    Endpoint,
) {
    client_with_http3_cache_and_timeout(tls, cache, Some(LOCAL_ATTEMPT_TIMEOUT)).await
}

async fn client_with_http3_cache_and_timeout(
    tls: TlsClientConfig,
    cache: AltSvcCache,
    attempt_timeout: Option<Duration>,
) -> (
    impl Service<Request, Output = Response, Error: Debug>,
    Endpoint,
) {
    let endpoint = Endpoint::build(WeakScope::detached())
        .bind_address(SocketAddress::local_ipv4(0))
        .await
        .unwrap();
    let builder = EasyHttpWebClient::connector_builder(WeakScope::detached())
        .with_default_tcp_connector()
        .with_custom_quic_connector(SharedQuicEndpoint::supplied(
            endpoint.clone(),
            WeakScope::detached(),
        ))
        .with_default_dns_connector()
        .with_default_proxy_support();
    // The TLS stage gives QUIC the same provider as the stream, so native
    // overrides exercise both transports.
    #[cfg(feature = "boring")]
    let builder = builder.with_tls_support_using_boringssl(tls);
    #[cfg(not(feature = "boring"))]
    let builder = builder.with_tls_support_using_rustls(tls);
    let client = builder
        .with_default_http_connector()
        .with_default_connection_pool()
        .with_alt_svc_cache(cache)
        .configure_http_service(|selector| {
            if let Some(timeout) = attempt_timeout {
                selector.set_attempt_timeout(timeout);
            }
        })
        .build_client();
    (client, endpoint)
}

async fn close_client_endpoint(endpoint: Endpoint) {
    endpoint.close(0u32, b"done");
    timeout(TEST_TIMEOUT, endpoint.shutdown()).await.unwrap();
}

fn credentials() -> (ServerAuthData, TlsClientConfig) {
    let auth = ServerAuthData::new_generated(GeneratedServerAuthConfig::default()).unwrap();
    let tls = TlsClientConfig::default_http()
        .try_with_server_trust_anchors(auth.cert_chain.clone())
        .unwrap();
    (auth, tls)
}

async fn complete(
    client: &impl Service<Request, Output = Response, Error: Debug>,
    request: Request,
) -> (StatusCode, Version) {
    let response = timeout(TEST_TIMEOUT, client.serve(request))
        .await
        .unwrap()
        .unwrap();
    let result = (response.status(), response.version());
    assert_eq!(
        timeout(TEST_TIMEOUT, response.into_body().collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes(),
        "delivered"
    );
    result
}

fn seed(cache: &AltSvcCache, origin: &HttpOrigin, advertisement: &str) {
    let mut headers = HeaderMap::new();
    headers.insert(header::ALT_SVC, advertisement.parse().unwrap());
    cache.record(origin, &headers, Duration::ZERO);
}

#[tokio::test]
async fn default_client_request_trust_does_not_publish_shared_discovery() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth.clone(), Version::HTTP_2).await;
    let alternative = Server::start(auth, Version::HTTP_3).await;
    // Request-specific trust must not publish discovery to the shared client cache.
    origin.reply(Reply::advertise(&format!(
        "h3=\":{}\"",
        alternative.address.port()
    )));
    let client = DefaultHttpWebClient::default();
    let request = || {
        let request = origin.request();
        request.extensions().extend(tls.as_extensions());
        request
    };

    assert_eq!(complete(&client, request()).await.1, Version::HTTP_2);
    assert_eq!(complete(&client, request()).await.1, Version::HTTP_2);
    assert_eq!(
        complete(&client.clone(), request()).await.1,
        Version::HTTP_2
    );
    assert_eq!(origin.request_count(), 3);
    assert_eq!(alternative.request_count(), 0);
    assert_eq!(alternative.accepted.load(Ordering::SeqCst), 0);

    drop(client);
    alternative.close().await;
    origin.close().await;
}

/// Forwarded context describes the client's request, not this hop: a reverse proxy that
/// trusted it and points the request at its backend connects to, names in SNI and sends the
/// backend's own target, on every version.
#[tokio::test]
async fn forwarded_context_never_steers_where_a_client_connects() {
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        let (auth, tls) = credentials();
        let backend = Server::start(auth, version).await;
        let (client, endpoint) = client_with_http3(tls).await;
        let request = backend.request();
        request.extensions().insert(
            rama::net::forwarded::Forwarded::try_from(r#"host="public.test";proto=http"#).unwrap(),
        );
        assert_eq!(
            complete(&client, request).await.0,
            StatusCode::OK,
            "{version:?}"
        );
        let (sni, authority) = {
            let observations = backend.observations.lock();
            (
                observations[0].sni.clone(),
                observations[0].authority.clone(),
            )
        };
        assert_eq!(sni.as_deref(), Some("localhost"), "{version:?}");
        assert_eq!(
            authority,
            format!("localhost:{}", backend.address.port()),
            "{version:?}"
        );
        close_client_endpoint(endpoint).await;
    }
}

#[derive(Debug, Clone, rama::extensions::Extension)]
struct RequestMarker;

/// A response forks its request's extensions on every version, so request-scoped context
/// (such as a client's logging switch) is visible from the response.
#[tokio::test]
async fn responses_fork_their_request_extensions_on_every_version() {
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        let (auth, tls) = credentials();
        let backend = Server::start(auth, version).await;
        let (client, endpoint) = client_with_http3(tls).await;
        let request = backend.request();
        request.extensions().insert(RequestMarker);
        let response = timeout(TEST_TIMEOUT, client.serve(request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.version(), version);
        assert!(
            response.extensions().get_ref::<RequestMarker>().is_some(),
            "{version:?}"
        );
        drop(response);
        close_client_endpoint(endpoint).await;
    }
}

#[tokio::test]
async fn default_client_supports_h3_prior_knowledge() {
    let (auth, tls) = credentials();
    let server = Server::start(auth, Version::HTTP_3).await;
    let cancel = CancellationToken::new();
    let shutdown = Scope::new().with_signal(cancel.clone().cancelled_owned());
    let client = DefaultHttpWebClient::default_with_scope(shutdown.clone_weak());
    for _ in 0..2 {
        let request = server.request();
        assert_eq!(request.version(), Version::HTTP_3);
        request.extensions().extend(tls.as_extensions());
        assert_eq!(complete(&client, request).await.1, Version::HTTP_3);
    }
    assert_eq!(server.accepted.load(Ordering::SeqCst), 1);

    drop(client);
    cancel.cancel();
    tokio::time::timeout(TEST_TIMEOUT, shutdown.join())
        .await
        .unwrap()
        .unwrap();
    server.close().await;
}

#[tokio::test]
async fn client_falls_back_when_advertised_h3_is_unreachable() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth, Version::HTTP_2).await;
    // Keep the port bound but never answer: deterministically model blocked UDP.
    let unavailable = UdpSocket::bind(SocketAddr::from(SocketAddress::local_ipv4(0)))
        .await
        .unwrap();
    origin.reply(Reply::advertise(&format!(
        "h3=\"{}\"",
        unavailable.local_addr().unwrap()
    )));
    // This case specifically exercises the production fallback timer.
    let (client, endpoint) =
        client_with_http3_cache_and_timeout(tls, AltSvcCache::default(), None).await;
    let request = || origin.request();
    assert_eq!(complete(&client, request()).await.1, Version::HTTP_2);

    // Windows reports an error when recv_from truncates a UDP datagram.
    let mut datagram = vec![0; usize::from(u16::MAX)];
    let (response, attempted) = tokio::join!(
        complete(&client, request()),
        timeout(TEST_TIMEOUT, unavailable.recv_from(&mut datagram)),
    );
    attempted.unwrap().unwrap();
    assert_eq!(response.1, Version::HTTP_2);
    assert_eq!(complete(&client, request()).await.1, Version::HTTP_2);
    assert_eq!(origin.request_count(), 3);
    assert_eq!(origin.accepted.load(Ordering::SeqCst), 1);

    drop(client);
    close_client_endpoint(endpoint).await;
    origin.close().await;
}

#[tokio::test]
async fn h2_altsvc_frame_discovers_h3_without_a_response_header() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth.clone(), Version::HTTP_2).await;
    let alternative = Server::start(auth, Version::HTTP_3).await;
    origin.reply(Reply {
        alt_svc_frame: Some(
            AltSvcFrame::new(
                StreamId::zero(),
                Bytes::from(format!("https://localhost:{}", origin.address.port())),
                Bytes::from(format!("h3=\"{}\"", alternative.address)),
            )
            .unwrap(),
        ),
        ..Reply::default()
    });
    let cache = AltSvcCache::default();
    let (client, endpoint) = client_with_http3_cache(tls, cache.clone()).await;
    let response = timeout(TEST_TIMEOUT, client.serve(origin.request()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.version(), Version::HTTP_2);
    assert!(!response.headers().contains_key(header::ALT_SVC));
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "delivered"
    );

    // No second HTTP exchange is needed to deliver the connection-level hint.
    timeout(TEST_TIMEOUT, async {
        while cache.lookup(&origin.origin()).is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(complete(&client, origin.request()).await.1, Version::HTTP_3);
    assert_eq!(origin.request_count(), 1);
    {
        let observations = alternative.observations.lock();
        let observed = &observations[0];
        assert_eq!(observed.version, Version::HTTP_3);
        assert_eq!(
            observed.authority,
            format!("localhost:{}", origin.address.port())
        );
        assert_eq!(observed.sni.as_deref(), Some("localhost"));
        assert_eq!(
            observed.alt_used.as_deref(),
            Some(alternative.address.to_string().as_str())
        );
        assert_eq!(observed.body, "dispatched once");
    }
    // Without opting in, the same alternative is used but no Alt-Used is sent.
    assert_eq!(
        complete(&client, origin.request_without_alt_used()).await.1,
        Version::HTTP_3
    );
    assert_eq!(alternative.observations.lock()[1].alt_used, None);
    drop(client);
    close_client_endpoint(endpoint).await;
    origin.close().await;
    alternative.close().await;
}

#[tokio::test]
async fn h2_alt_svc_headers_and_frames_replace_and_clear_the_same_cache() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth, Version::HTTP_2).await;
    let cache = AltSvcCache::default();
    // This client cannot use H3, so each exchange stays on the origin while
    // still recording its advertisements, independently of supported protocols.
    let client = client(tls, cache.clone());

    for (frame, advertisement, expected_port) in [
        (false, "h3=\":8443\"", Some(8443)),
        (true, "h3=\":9443\"", Some(9443)),
        (false, "clear", None),
        (true, "h3=\":8443\"", Some(8443)),
        (false, "h3=\":9443\"", Some(9443)),
        (true, "clear", None),
    ] {
        let reply = if frame {
            Reply {
                alt_svc_frame: Some(
                    AltSvcFrame::new(
                        StreamId::zero(),
                        Bytes::from(format!("https://localhost:{}", origin.address.port())),
                        Bytes::from_static(advertisement.as_bytes()),
                    )
                    .unwrap(),
                ),
                ..Reply::default()
            }
        } else {
            Reply::advertise(advertisement)
        };
        origin.reply(reply);
        assert_eq!(complete(&client, origin.request()).await.1, Version::HTTP_2);

        // Frames are connection-level events; wait for observation before the
        // next exchange so this tests replacement, not task scheduling order.
        timeout(TEST_TIMEOUT, async {
            loop {
                let snapshot = cache.lookup(&origin.origin());
                let actual = snapshot.as_ref().map(|snapshot| {
                    assert_eq!(snapshot.len(), 1, "advertisements must replace, not merge");
                    snapshot.get(0).unwrap().target.port
                });
                if actual == expected_port {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    assert_eq!(origin.request_count(), 6);
    drop(client);
    origin.close().await;
}

#[tokio::test]
async fn learns_h1_and_h2_alternatives_and_preserves_origin_and_sni() {
    for (protocol, version) in [("http%2F1.1", Version::HTTP_11), ("h2", Version::HTTP_2)] {
        let (auth, tls) = credentials();
        let origin = Server::start(auth.clone(), Version::HTTP_2).await;
        let alternative = Server::start(auth, version).await;
        origin.reply(Reply::advertise(&format!(
            "unknown=\":444\", {protocol}=\"{}\"",
            alternative.address
        )));
        let cache = AltSvcCache::default();
        let client = client(tls, cache.clone());
        assert_eq!(complete(&client, origin.request()).await.1, Version::HTTP_2);
        assert!(cache.lookup(&origin.origin()).is_some());
        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(origin.request_count(), 1);
        {
            let observations = alternative.observations.lock();
            let observed = &observations[0];
            assert_eq!(observed.version, version);
            assert_eq!(
                observed.authority,
                format!("localhost:{}", origin.address.port())
            );
            assert_eq!(observed.sni.as_deref(), Some("localhost"));
            assert_eq!(
                observed.alt_used.as_deref(),
                Some(alternative.address.to_string().as_str())
            );
            assert_eq!(observed.body, "dispatched once");
        }
        drop(client);
        origin.close().await;
        alternative.close().await;
    }
}

#[tokio::test]
async fn misdirected_response_suppresses_only_its_service_without_replaying_body() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth.clone(), Version::HTTP_2).await;
    let first = Server::start(auth.clone(), Version::HTTP_2).await;
    let second = Server::start(auth, Version::HTTP_11).await;
    first.reply(Reply {
        status: StatusCode::MISDIRECTED_REQUEST,
        ..Reply::default()
    });
    let cache = AltSvcCache::default();
    seed(
        &cache,
        &origin.origin(),
        &format!(
            "h2=\"{}\", http%2F1.1=\"{}\"",
            first.address, second.address
        ),
    );
    let client = client(tls, cache.clone());
    assert_eq!(
        complete(&client, origin.request()).await.0,
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(first.request_count(), 1);
    assert_eq!(second.request_count(), 0);
    assert_eq!(origin.request_count(), 0);
    assert_eq!(
        complete(&client, origin.request()).await,
        (StatusCode::OK, Version::HTTP_11)
    );
    assert_eq!(second.request_count(), 1);
    assert_eq!(first.request_count(), 1);
    drop(client);
    origin.close().await;
    first.close().await;
    second.close().await;
}

#[tokio::test]
async fn pooled_service_refreshes_advertisement_generation_before_421() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth.clone(), Version::HTTP_2).await;
    let alternative = Server::start(auth, Version::HTTP_2).await;
    let cache = AltSvcCache::default();
    let advertisement = format!("h2=\"{}\"; ma=600", alternative.address);
    seed(&cache, &origin.origin(), &advertisement);
    alternative.reply(Reply::advertise(&advertisement));
    alternative.reply(Reply {
        status: StatusCode::MISDIRECTED_REQUEST,
        ..Reply::default()
    });
    let client = client(tls, cache.clone());
    assert_eq!(complete(&client, origin.request()).await.0, StatusCode::OK);
    let snapshot = cache.lookup(&origin.origin()).unwrap();
    assert_eq!(
        complete(&client, origin.request()).await.0,
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(alternative.accepted.load(Ordering::SeqCst), 1);
    assert!(
        !cache.is_usable(&snapshot, 0),
        "421 must apply to the current lookup, including on a pooled connection"
    );
    assert_eq!(complete(&client, origin.request()).await.0, StatusCode::OK);
    assert_eq!(origin.request_count(), 1);
    assert_eq!(alternative.request_count(), 2);
    drop(client);
    origin.close().await;
    alternative.close().await;
}

#[tokio::test]
async fn alternative_response_reset_after_data_suppresses_later_selection() {
    for (protocol, version) in [("h2", Version::HTTP_2), ("h3", Version::HTTP_3)] {
        let (auth, tls) = credentials();
        let origin = Server::start(auth.clone(), Version::HTTP_2).await;
        let alternative = Server::start(auth, version).await;
        let cache = AltSvcCache::default();
        seed(
            &cache,
            &origin.origin(),
            &format!("{protocol}=\"{}\"", alternative.address),
        );
        let snapshot = cache.lookup(&origin.origin()).unwrap();
        let (reset, wait_for_reset) = oneshot::channel();
        let data = stream::once(async {
            Ok::<_, BoxError>(Frame::data(Bytes::from_static(b"received before reset")))
        });
        let failure = stream::once(async move {
            wait_for_reset.await.unwrap();
            Err::<Frame<Bytes>, _>(BoxError::from_static_str("server response interrupted"))
        });
        alternative.reply(Reply {
            body: Some(Body::from_frame_stream(data.chain(failure))),
            ..Reply::default()
        });
        let (client, endpoint) = client_with_http3_cache(tls, cache.clone()).await;
        let response = timeout(TEST_TIMEOUT, client.serve(origin.request()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.version(), version);
        let mut body = response.into_body();
        let first = timeout(TEST_TIMEOUT, body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.into_data().unwrap(), "received before reset");
        assert!(cache.is_usable(&snapshot, 0));
        reset.send(()).unwrap();
        timeout(TEST_TIMEOUT, body.collect())
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            !cache.is_usable(&snapshot, 0),
            "{protocol} peer reset after response headers must suppress the alternative"
        );
        assert_eq!(complete(&client, origin.request()).await.0, StatusCode::OK);
        assert_eq!(origin.request_count(), 1);
        assert_eq!(alternative.request_count(), 1);
        drop(client);
        close_client_endpoint(endpoint).await;
        origin.close().await;
        alternative.close().await;
    }
}

#[tokio::test]
async fn advertised_protocol_mismatch_falls_back_without_dispatching_to_alternative() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth.clone(), Version::HTTP_2).await;
    let alternative = Server::start(auth, Version::HTTP_11).await;
    let cache = AltSvcCache::default();
    seed(
        &cache,
        &origin.origin(),
        &format!("h2=\"{}\"", alternative.address),
    );
    let client = client(tls, cache);
    assert_eq!(complete(&client, origin.request()).await.0, StatusCode::OK);
    let attempted = alternative.accepted.load(Ordering::SeqCst);
    assert!(attempted > 0);
    assert_eq!(complete(&client, origin.request()).await.0, StatusCode::OK);
    assert_eq!(alternative.accepted.load(Ordering::SeqCst), attempted);
    assert_eq!(origin.request_count(), 2);
    assert_eq!(alternative.request_count(), 0);
    drop(client);
    origin.close().await;
    alternative.close().await;
}

#[tokio::test]
async fn cached_alternative_authentication_failure_falls_back_to_verified_origin() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth, Version::HTTP_2).await;
    let (untrusted, _) = credentials();
    let alternative = Server::start(untrusted, Version::HTTP_2).await;
    let cache = AltSvcCache::default();
    seed(
        &cache,
        &origin.origin(),
        &format!("h2=\"{}\"", alternative.address),
    );
    let client = client(tls, cache);
    assert_eq!(complete(&client, origin.request()).await.0, StatusCode::OK);
    let attempted = alternative.accepted.load(Ordering::SeqCst);
    assert!(attempted > 0);
    assert_eq!(complete(&client, origin.request()).await.0, StatusCode::OK);
    assert_eq!(alternative.accepted.load(Ordering::SeqCst), attempted);
    assert_eq!(origin.request_count(), 2);
    assert_eq!(alternative.request_count(), 0);
    drop(client);
    origin.close().await;
    alternative.close().await;
}

#[tokio::test]
async fn request_tls_overrides_do_not_poison_shared_alternatives() {
    for (protocol, version) in [("h2", Version::HTTP_2), ("h3", Version::HTTP_3)] {
        let (auth, tls) = credentials();
        let origin = Server::start(auth.clone(), Version::HTTP_2).await;
        let alternative = Server::start(auth, version).await;
        let cache = AltSvcCache::default();
        seed(
            &cache,
            &origin.origin(),
            &format!("{protocol}=\"{}\"", alternative.address),
        );
        let (client, endpoint) = client_with_http3_cache(tls, cache).await;

        let insecure = origin.request();
        insecure
            .extensions()
            .insert(TlsServerVerify(ServerVerifyMode::Disable));
        assert_eq!(complete(&client, insecure).await.1, Version::HTTP_2);
        assert_eq!(alternative.accepted.load(Ordering::SeqCst), 0);
        assert_eq!(complete(&client, origin.request()).await.1, version);

        let mismatched_name = origin.request();
        mismatched_name.extensions().extend(
            TlsClientConfig::new()
                .with_server_name(Domain::example())
                .as_extensions(),
        );
        let before = alternative.accepted.load(Ordering::SeqCst);
        assert!(
            timeout(TEST_TIMEOUT, client.serve(mismatched_name))
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(alternative.accepted.load(Ordering::SeqCst), before);
        assert_eq!(complete(&client, origin.request()).await.1, version);

        let invalid_pins = origin.request();
        invalid_pins
            .extensions()
            .insert(TlsServerCertPins::new(TlsServerCertPin::SpkiSha256(
                [1; 32],
            )));
        assert!(
            timeout(TEST_TIMEOUT, client.serve(invalid_pins))
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(alternative.request_count(), 3);
        assert_eq!(origin.request_count(), 1);

        drop(client);
        close_client_endpoint(endpoint).await;
        origin.close().await;
        alternative.close().await;
    }
}

#[tokio::test]
async fn connector_tls_defaults_control_alternative_eligibility() {
    for (protocol, version) in [("h2", Version::HTTP_2), ("h3", Version::HTTP_3)] {
        let (auth, tls) = credentials();
        let origin = Server::start(auth.clone(), Version::HTTP_2).await;
        let alternative = Server::start(auth, version).await;
        let cache = AltSvcCache::default();
        seed(
            &cache,
            &origin.origin(),
            &format!("{protocol}=\"{}\"", alternative.address),
        );
        let (client, endpoint) =
            client_with_http3_cache(tls.with_server_verify(ServerVerifyMode::Disable), cache).await;

        assert_eq!(complete(&client, origin.request()).await.1, Version::HTTP_2);
        assert_eq!(alternative.accepted.load(Ordering::SeqCst), 0);
        let verified = origin.request();
        verified
            .extensions()
            .insert(TlsServerVerify(ServerVerifyMode::Auto));
        assert_eq!(complete(&client, verified).await.1, version);
        assert_eq!(origin.request_count(), 1);
        assert_eq!(alternative.request_count(), 1);

        drop(client);
        close_client_endpoint(endpoint).await;
        origin.close().await;
        alternative.close().await;
    }
}

#[tokio::test]
async fn changed_certificate_pins_cannot_reuse_alternative_connection() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth.clone(), Version::HTTP_2).await;
    let alternative = Server::start(auth, Version::HTTP_2).await;
    let cache = AltSvcCache::default();
    seed(
        &cache,
        &origin.origin(),
        &format!("h2=\"{}\"", alternative.address),
    );
    let client = client(tls, cache);
    complete(&client, origin.request()).await;
    complete(&client, origin.request()).await;
    assert_eq!(alternative.accepted.load(Ordering::SeqCst), 1);
    let request = origin.request();
    request
        .extensions()
        .insert(TlsServerCertPins::new(TlsServerCertPin::SpkiSha256(
            [1; 32],
        )));
    assert!(
        timeout(TEST_TIMEOUT, client.serve(request))
            .await
            .unwrap()
            .is_err()
    );
    assert_eq!(alternative.request_count(), 2);
    assert_eq!(origin.request_count(), 0);
    drop(client);
    origin.close().await;
    alternative.close().await;
}

#[tokio::test]
async fn timed_out_alternative_cannot_bypass_new_pins_on_pooled_origin() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth, Version::HTTP_2).await;
    let listener = TokioTcpListener::bind(SocketAddr::from(SocketAddress::local_ipv4(0)))
        .await
        .unwrap();
    let stalled_address = listener.local_addr().unwrap();
    let stalled = spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            sockets.push(socket);
        }
    });
    let cache = AltSvcCache::default();
    let client = client_with_attempt_timeout(tls, cache.clone(), None);
    for _ in 0..2 {
        seed(
            &cache,
            &origin.origin(),
            &format!("h2=\"{stalled_address}\""),
        );
        complete(&client, origin.request()).await;
    }
    assert_eq!(origin.accepted.load(Ordering::SeqCst), 1);
    seed(
        &cache,
        &origin.origin(),
        &format!("h2=\"{stalled_address}\""),
    );
    let request = origin.request();
    request
        .extensions()
        .insert(TlsServerCertPins::new(TlsServerCertPin::SpkiSha256(
            [1; 32],
        )));
    assert!(
        timeout(TEST_TIMEOUT, client.serve(request))
            .await
            .unwrap()
            .is_err()
    );
    assert_eq!(
        origin.request_count(),
        2,
        "the pin-restricted body must never be dispatched"
    );
    stalled.abort();
    drop(client);
    origin.close().await;
}

#[tokio::test]
async fn alternative_target_is_reached_through_selected_proxy_route() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth.clone(), Version::HTTP_2).await;
    let alternative = Server::start(auth.clone(), Version::HTTP_2).await;
    let quic_alternative = Server::start(auth, Version::HTTP_3).await;
    let cancel = CancellationToken::new();
    let shutdown = Scope::new().with_signal(cancel.clone().cancelled_owned());
    let scope = shutdown.clone_weak();
    let listener = TcpListener::bind_address(SocketAddress::local_ipv4(0), scope.clone())
        .await
        .unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let targets = Arc::new(Mutex::new(Vec::new()));
    let refused = Arc::new(Mutex::new(None::<(u16, StatusCode)>));
    let connect = EagerHttpProxyConnector::new(
        DnsConnector::new(TcpConnector::new()),
        IoForwardService::new(scope.clone()),
    );
    let service = (
        MapInputLayer::new({
            let targets = targets.clone();
            move |request: Request| {
                assert_eq!(request.method(), Method::CONNECT);
                targets.lock().push(request.uri().to_string());
                request
            }
        }),
        UpgradeLayer::new(scope.clone(), MethodMatcher::CONNECT, connect),
    )
        .into_layer(service_fn(async |_request: Request| {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .body(Body::empty())
                    .unwrap(),
            )
        }));
    let service = service_fn({
        let refused = refused.clone();
        let targets = targets.clone();
        move |request: Request| {
            let service = service.clone();
            let rejection = *refused.lock();
            let targets = targets.clone();
            async move {
                if let Some((port, status)) = rejection
                    && request.uri().port_u16() == Some(port)
                {
                    targets.lock().push(request.uri().to_string());
                    return Ok::<_, Infallible>(
                        Response::builder()
                            .status(status)
                            .body(Body::empty())
                            .unwrap(),
                    );
                }
                service.serve(request).await
            }
        }
    });
    let task = spawn(listener.serve(HttpServer::auto(scope).service(service)));

    // This address identifies a refused route without relying on an unowned
    // port. Every other dial still uses real TCP, including the working proxy.
    let unavailable_address = SocketAddr::from(([192, 0, 2, 1], 8080));
    let refused_attempts = Arc::new(AtomicUsize::new(0));
    let transport = {
        let refused_attempts = refused_attempts.clone();
        move |address| {
            let refused_attempts = refused_attempts.clone();
            async move {
                if address == unavailable_address {
                    refused_attempts.fetch_add(1, Ordering::SeqCst);
                    return Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
                }
                ().connect(address).await
            }
        }
    };

    let cache = AltSvcCache::default();
    seed(
        &cache,
        &origin.origin(),
        &format!("h2=\"{}\"", alternative.address),
    );
    // Allow the working proxy's TLS handshake to finish under CI load while
    // testing route fallback independently of the default speculative deadline.
    let initial_client =
        client_with_transport(tls.clone(), cache, Some(LOCAL_ATTEMPT_TIMEOUT), transport);
    let request = origin.request();
    request.extensions().insert(ProxyRoutes::new([
        ProxyRoute::from(
            format!("http://{unavailable_address}")
                .parse::<ProxyAddress>()
                .unwrap(),
        ),
        ProxyRoute::from(
            format!("http://{proxy_address}")
                .parse::<ProxyAddress>()
                .unwrap(),
        ),
    ]));
    assert_eq!(complete(&initial_client, request).await.1, Version::HTTP_2);
    assert!(refused_attempts.load(Ordering::SeqCst) > 0);
    assert_eq!(*targets.lock(), [alternative.address.to_string()]);
    assert_eq!(origin.request_count(), 0);
    assert_eq!(alternative.request_count(), 1);
    {
        let observations = alternative.observations.lock();
        assert_eq!(observations[0].sni.as_deref(), Some("localhost"));
        assert_eq!(
            observations[0].authority,
            format!("localhost:{}", origin.address.port())
        );
    }
    drop(initial_client);

    // A real CONNECT refusal concerns the alternative's endpoint, not the
    // origin or the proxy's ability to reach it. Keep both selector and proxy
    // failure caches in this path, including a second request after failure.
    for status in [
        StatusCode::FORBIDDEN,
        StatusCode::BAD_GATEWAY,
        StatusCode::GATEWAY_TIMEOUT,
    ] {
        *refused.lock() = Some((alternative.address.port(), status));
        let cache = AltSvcCache::default();
        seed(
            &cache,
            &origin.origin(),
            &format!("h2=\"{}\"", alternative.address),
        );
        let client = client(tls.clone(), cache);
        let before = targets.lock().len();
        for _ in 0..2 {
            let request = origin.request();
            request
                .extensions()
                .insert(ProxyRoutes::new([ProxyRoute::from(
                    format!("http://{proxy_address}")
                        .parse::<ProxyAddress>()
                        .unwrap(),
                )]));
            assert_eq!(complete(&client, request).await.0, StatusCode::OK);
        }
        assert_eq!(targets.lock().len(), before + 2);
        assert_eq!(targets.lock()[before], alternative.address.to_string());
        assert_eq!(
            targets.lock()[before + 1],
            format!("localhost:{}", origin.address.port())
        );
        drop(client);
    }
    *refused.lock() = None;

    // An unsupported local QUIC proxy capability must leave the working proxy
    // available for origin fallback, including on the next request. An explicit
    // DIRECT backup must not bypass it merely because H3 was advertised.
    let proxy = ProxyRoute::from(
        format!("http://{proxy_address}")
            .parse::<ProxyAddress>()
            .unwrap(),
    );
    for routes in [vec![proxy.clone()], vec![proxy, ProxyRoute::Direct]] {
        let cache = AltSvcCache::default();
        seed(
            &cache,
            &origin.origin(),
            &format!("h3=\"{}\"", quic_alternative.address),
        );
        let (client, endpoint) = client_with_http3_cache(tls.clone(), cache).await;
        let before = targets.lock().len();
        for _ in 0..2 {
            let request = origin.request();
            request
                .extensions()
                .insert(ProxyRoutes::new(routes.clone()));
            assert_eq!(complete(&client, request).await.1, Version::HTTP_2);
        }
        assert_eq!(
            targets.lock().len(),
            before + 1,
            "origin connection must traverse the proxy and then be pooled"
        );
        assert_eq!(
            targets.lock().last().unwrap(),
            &format!("localhost:{}", origin.address.port())
        );
        assert_eq!(
            quic_alternative.request_count(),
            0,
            "the direct QUIC connector must never bypass the selected proxy"
        );
        drop(client);
        close_client_endpoint(endpoint).await;
    }
    assert_eq!(origin.request_count(), 10);
    quic_alternative.close().await;
    cancel.cancel();
    tokio::time::timeout(TEST_TIMEOUT, shutdown.join())
        .await
        .unwrap()
        .unwrap();
    task.await.unwrap();
    origin.close().await;
    alternative.close().await;
}

#[tokio::test]
async fn ordinary_origin_pool_does_not_bypass_new_certificate_pins() {
    for version in [Version::HTTP_11, Version::HTTP_2] {
        let (auth, tls) = credentials();
        let origin = Server::start(auth, version).await;
        let client = client(tls, AltSvcCache::default());
        for _ in 0..2 {
            assert_eq!(complete(&client, origin.request()).await.1, version);
        }
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 1);

        let request = origin.request();
        request
            .extensions()
            .insert(TlsServerCertPins::new(TlsServerCertPin::SpkiSha256(
                [1; 32],
            )));
        assert!(
            timeout(TEST_TIMEOUT, client.serve(request))
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(
            origin.request_count(),
            2,
            "a pooled connection must not bypass newly requested pins"
        );
        assert_eq!(
            origin.accepted.load(Ordering::SeqCst),
            2,
            "the changed pin policy requires a fresh handshake"
        );

        // An isolated failure must not corrupt the still-compatible original pool.
        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 2);
        drop(client);
        origin.close().await;
    }
}

#[tokio::test]
async fn ordinary_origin_pool_does_not_reuse_unverified_connection_for_verified_request() {
    for version in [Version::HTTP_11, Version::HTTP_2] {
        let (auth, _) = credentials();
        let origin = Server::start(auth, version).await;
        let tls = TlsClientConfig::default_http().with_server_verify(ServerVerifyMode::Disable);
        let client = client(tls, AltSvcCache::default());
        for _ in 0..2 {
            assert_eq!(complete(&client, origin.request()).await.1, version);
        }
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 1);

        let request = origin.request();
        request
            .extensions()
            .insert(TlsServerVerify(ServerVerifyMode::Auto));
        assert!(
            timeout(TEST_TIMEOUT, client.serve(request))
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(
            origin.request_count(),
            2,
            "verified requests must not use an unverified pooled connection"
        );
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 2);

        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 2);
        drop(client);
        origin.close().await;
    }
}

#[tokio::test]
async fn connector_and_request_client_credentials_reuse_compatible_connections() {
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        let (auth, tls) = credentials();
        let credentials = ClientAuth::Single(ClientAuthData {
            private_key: auth.private_key.clone_key(),
            cert_chain: auth.cert_chain.clone(),
        });
        let origin = Server::start(auth, version).await;
        let (client, endpoint) = client_with_http3(tls.with_client_auth(credentials.clone())).await;
        for _ in 0..3 {
            assert_eq!(complete(&client, origin.request()).await.1, version);
        }
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 1, "{version:?}");
        for _ in 0..2 {
            let request = origin.request();
            TlsClientConfig::new()
                .with_client_auth(credentials.clone())
                .write_to(request.extensions());
            assert_eq!(complete(&client, request).await.1, version);
        }
        assert_eq!(
            origin.accepted.load(Ordering::SeqCst),
            2,
            "equivalent request credentials share their connection"
        );
        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(
            origin.accepted.load(Ordering::SeqCst),
            2,
            "fixed credentials retain their pooled connection"
        );
        drop(client);
        close_client_endpoint(endpoint).await;
        origin.close().await;
    }
}

#[tokio::test]
async fn fixed_custom_tls_connector_reuses_connections() {
    for version in [Version::HTTP_11, Version::HTTP_2] {
        let (auth, tls) = credentials();
        let origin = Server::start(auth, version).await;
        // Native settings belong to this connector's fixed policy. Their presence
        // alone must not disable reuse of connections created by that connector.
        #[cfg(feature = "boring")]
        let tls = tls.with_grease(true);
        let tls = tls.with_store_server_cert_chain(true);
        let client = EasyHttpWebClient::connector_builder(WeakScope::detached())
            .with_default_transport_connector()
            .with_default_dns_connector()
            .with_default_proxy_support()
            .with_custom_tls_connector(TlsConnectorLayer::auto().with_base_config(tls))
            .with_default_http_connector()
            .with_default_connection_pool()
            .build_client();

        for _ in 0..3 {
            assert_eq!(complete(&client, origin.request()).await.1, version);
        }
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 1);
        assert_eq!(origin.request_count(), 3);
        for _ in 0..2 {
            let request = origin.request();
            request.extensions().insert(TlsStoreServerCertChain(false));
            assert_eq!(complete(&client, request).await.1, version);
        }
        assert_eq!(
            origin.accepted.load(Ordering::SeqCst),
            2,
            "custom connector automatically separates and reuses its request policies"
        );
        let request = origin.request();
        request
            .extensions()
            .insert(TlsServerCertPins::new(TlsServerCertPin::SpkiSha256(
                [1; 32],
            )));
        assert!(
            timeout(TEST_TIMEOUT, client.serve(request))
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(
            origin.accepted.load(Ordering::SeqCst),
            3,
            "failed override leaves the compatible original connection reusable"
        );
        drop(client);
        origin.close().await;
    }
}

#[tokio::test]
async fn custom_http3_connector_publishes_its_own_pool_policy() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth, Version::HTTP_3).await;
    let endpoint = Endpoint::bind_client(WeakScope::detached(), SocketAddress::local_ipv4(0))
        .await
        .unwrap();
    let h3 = Http3Connector::builder(WeakScope::detached())
        .with_endpoint(endpoint.clone())
        .with_tls_config(tls)
        .build()
        .await
        .unwrap();
    // The generic custom path receives only the connector. Pooling learns TLS
    // compatibility from its returned connection, without duplicate setup.
    let client = EasyHttpWebClient::connector_builder(WeakScope::detached())
        .with_default_transport_connector()
        .with_default_dns_connector()
        .without_proxy_support()
        .without_tls_support()
        .with_custom_http_connector(
            HttpConnectorLayer::<Body>::new(WeakScope::detached())
                .with_http3_connector(DnsConnector::new(h3)),
        )
        .with_default_connection_pool()
        .build_client();
    for _ in 0..2 {
        assert_eq!(complete(&client, origin.request()).await.1, Version::HTTP_3);
    }
    assert_eq!(origin.accepted.load(Ordering::SeqCst), 1);
    for _ in 0..2 {
        let request = origin.request();
        request
            .extensions()
            .insert(TlsServerVerify(ServerVerifyMode::Disable));
        assert_eq!(complete(&client, request).await.1, Version::HTTP_3);
    }
    assert_eq!(origin.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(complete(&client, origin.request()).await.1, Version::HTTP_3);
    assert_eq!(
        origin.accepted.load(Ordering::SeqCst),
        2,
        "verified request must select its verified connection"
    );
    drop(client);
    close_client_endpoint(endpoint).await;
    origin.close().await;
}

fn explicit_tls_policy(auth: &ServerAuthData) -> TlsClientConfig {
    TlsClientConfig::new()
        .try_with_server_trust_anchors(auth.cert_chain.clone())
        .unwrap()
        .with_server_verify(ServerVerifyMode::Auto)
        .with_server_name(Domain::tld_localhost())
        .with_server_cert_pins(TlsServerCertPins::new(TlsServerCertPin::ExactDer(
            auth.cert_chain[0].clone(),
        )))
        .with_store_server_cert_chain(false)
}

#[derive(Debug, Clone, Copy)]
enum PolicyVariation {
    Original,
    Pins,
    Trust,
    Verification,
    CaptureChain,
}

#[tokio::test]
async fn equivalent_request_tls_policies_reuse_only_compatible_connections() {
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        let (auth, tls) = credentials();
        let (other_auth, _) = credentials();
        let origin = Server::start(auth.clone(), version).await;
        let (client, endpoint) = client_with_http3(tls).await;
        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 1);

        for (policy_index, variation) in [
            PolicyVariation::Original,
            PolicyVariation::Pins,
            PolicyVariation::Trust,
            PolicyVariation::Verification,
            PolicyVariation::CaptureChain,
        ]
        .into_iter()
        .enumerate()
        {
            for _ in 0..2 {
                // Rebuild every config and its certificate collections independently.
                let policy = explicit_tls_policy(&auth);
                let policy = match variation {
                    PolicyVariation::Original => policy,
                    PolicyVariation::Pins => policy.with_server_cert_pins(TlsServerCertPins::new(
                        TlsServerCertPin::spki_sha256_of(&auth.cert_chain[0]).unwrap(),
                    )),
                    PolicyVariation::Trust => policy
                        .try_with_server_trust_anchors(
                            auth.cert_chain
                                .iter()
                                .chain(other_auth.cert_chain.iter())
                                .cloned(),
                        )
                        .unwrap(),
                    PolicyVariation::Verification => {
                        policy.with_server_verify(ServerVerifyMode::Disable)
                    }
                    PolicyVariation::CaptureChain => policy.with_store_server_cert_chain(true),
                };
                let request = origin.request();
                request.extensions().extend(policy.as_extensions());
                assert_eq!(complete(&client, request).await.1, version);
                assert_eq!(origin.accepted.load(Ordering::SeqCst), policy_index + 2);
            }
        }
        // Both the original override pool and the connector baseline remain reusable.
        let request = origin.request();
        request
            .extensions()
            .extend(explicit_tls_policy(&auth).as_extensions());
        assert_eq!(complete(&client, request).await.1, version);
        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 6);
        drop(client);
        close_client_endpoint(endpoint).await;
        origin.close().await;
    }
}

#[tokio::test]
async fn changed_request_tls_identity_cannot_borrow_an_authenticated_connection() {
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        let (auth, tls) = credentials();
        let (untrusted, _) = credentials();
        let origin = Server::start(auth.clone(), version).await;
        let (client, endpoint) = client_with_http3(tls).await;
        let request = origin.request();
        request
            .extensions()
            .extend(explicit_tls_policy(&auth).as_extensions());
        assert_eq!(complete(&client, request).await.1, version);

        let invalid_policies = [
            explicit_tls_policy(&auth).with_server_cert_pins(TlsServerCertPins::new(
                TlsServerCertPin::SpkiSha256([1; 32]),
            )),
            explicit_tls_policy(&auth)
                .try_with_server_trust_anchors(untrusted.cert_chain)
                .unwrap(),
            explicit_tls_policy(&auth).with_server_name(Domain::example()),
        ];
        for (index, policy) in invalid_policies.into_iter().enumerate() {
            let request = origin.request();
            request.extensions().extend(policy.as_extensions());
            assert!(
                timeout(TEST_TIMEOUT, client.serve(request))
                    .await
                    .unwrap()
                    .is_err()
            );
            assert_eq!(
                origin.request_count(),
                index + 1,
                "failed authentication must not dispatch a body"
            );
            assert_eq!(origin.accepted.load(Ordering::SeqCst), index + 2);
            let request = origin.request();
            request
                .extensions()
                .extend(explicit_tls_policy(&auth).as_extensions());
            assert_eq!(complete(&client, request).await.1, version);
            assert_eq!(origin.accepted.load(Ordering::SeqCst), index + 2);
        }
        drop(client);
        close_client_endpoint(endpoint).await;
        origin.close().await;
    }
}

#[tokio::test]
async fn explicit_default_tls_overrides_remain_distinct_from_nondefault_baseline() {
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        let (auth, _) = credentials();
        let origin = Server::start(auth, version).await;
        let tls = TlsClientConfig::default_http()
            .with_server_verify(ServerVerifyMode::Disable)
            .with_store_server_cert_chain(true);
        let (client, endpoint) = client_with_http3(tls).await;
        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 1);

        // Explicit false replaces the fixed true; repeated false overrides reuse.
        for _ in 0..2 {
            let request = origin.request();
            request.extensions().extend(
                TlsClientConfig::new()
                    .with_store_server_cert_chain(false)
                    .as_extensions(),
            );
            assert_eq!(complete(&client, request).await.1, version);
            assert_eq!(origin.accepted.load(Ordering::SeqCst), 2);
        }
        let request = origin.request();
        request
            .extensions()
            .insert(TlsServerVerify(ServerVerifyMode::Auto));
        assert!(
            timeout(TEST_TIMEOUT, client.serve(request))
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 3);
        assert_eq!(origin.request_count(), 3);
        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 3);
        drop(client);
        close_client_endpoint(endpoint).await;
        origin.close().await;
    }
}

#[tokio::test]
async fn http3_unknown_length_trailers_and_head_preserve_the_pooled_connection() {
    let (auth, tls) = credentials();
    let origin = Server::start(auth, Version::HTTP_3).await;
    let (client, endpoint) = client_with_http3(tls).await;
    let mut trailers = HeaderMap::new();
    trailers.insert("x-complete", "yes".parse().unwrap());
    origin.reply(Reply {
        body: Some(Body::from_frame_stream(stream::iter([
            Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"streamed "))),
            Ok(Frame::data(Bytes::from_static(b"body"))),
            Ok(Frame::trailers(trailers)),
        ]))),
        ..Default::default()
    });
    let response = timeout(TEST_TIMEOUT, client.serve(origin.request()))
        .await
        .unwrap()
        .unwrap();
    assert!(!response.headers().contains_key(header::CONTENT_LENGTH));
    let body = timeout(TEST_TIMEOUT, response.into_body().collect())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(body.trailers().unwrap()["x-complete"], "yes");
    assert_eq!(body.to_bytes(), "streamed body");

    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_LENGTH, "9".parse().unwrap());
    origin.reply(Reply {
        headers,
        body: Some(Body::empty()),
        ..Default::default()
    });
    let mut request = origin.request();
    *request.method_mut() = Method::HEAD;
    *request.body_mut() = Body::empty();
    let response = timeout(TEST_TIMEOUT, client.serve(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.headers()[header::CONTENT_LENGTH], "9");
    assert!(
        timeout(TEST_TIMEOUT, response.into_body().collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    assert_eq!(complete(&client, origin.request()).await.1, Version::HTTP_3);
    assert_eq!(origin.accepted.load(Ordering::SeqCst), 1);
    drop(client);
    close_client_endpoint(endpoint).await;
    origin.close().await;
}

#[tokio::test]
async fn shared_custom_keylog_reuses_connections_and_replacements_are_isolated() {
    #[derive(Debug, Default)]
    struct Capture {
        lines: AtomicUsize,
        idle_lines: AtomicUsize,
        users: AtomicIsize,
    }

    impl KeyLogSink for Capture {
        fn write_line(&self, _: &str) {
            if self.users.load(Ordering::SeqCst) <= 0 {
                self.idle_lines.fetch_add(1, Ordering::SeqCst);
            }
            self.lines.fetch_add(1, Ordering::SeqCst);
        }

        fn acquire(&self) {
            self.users.fetch_add(1, Ordering::SeqCst);
        }

        fn release(&self) {
            self.users.fetch_sub(1, Ordering::SeqCst);
        }
    }

    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        let (auth, tls) = credentials();
        let origin = Server::start(auth, version).await;
        let (client, endpoint) = client_with_http3(tls).await;
        let first = Arc::new(Capture::default());
        let second = Arc::new(Capture::default());
        for (sink, connections) in [(&first, 1), (&first, 1), (&second, 2), (&first, 2)] {
            let request = origin.request();
            // A fresh wrapper around the same sink must preserve its identity.
            TlsClientConfig::new()
                .with_keylog(KeyLogIntent::Custom(sink.clone()))
                .write_to(request.extensions());
            assert_eq!(complete(&client, request).await.1, version);
            assert_eq!(
                origin.accepted.load(Ordering::SeqCst),
                connections,
                "{version:?}"
            );
        }
        for sink in [&first, &second] {
            assert!(sink.lines.load(Ordering::SeqCst) > 0);
            assert_eq!(sink.idle_lines.load(Ordering::SeqCst), 0, "{version:?}");
        }
        assert!(
            first.users.load(Ordering::SeqCst) > 0,
            "{version:?}: a pooled connection is still a user"
        );
        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 3);
        drop(client);
        close_client_endpoint(endpoint).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while first.users.load(Ordering::SeqCst) != 0
                || second.users.load(Ordering::SeqCst) != 0
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{version:?}: connections release their sinks once closed"));
        origin.close().await;
    }
}

#[tokio::test]
async fn shared_request_tls_hooks_reuse_connections() {
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        let (auth, tls) = credentials();
        let origin = Server::start(auth.clone(), version).await;
        let (client, endpoint) = client_with_http3(tls).await;
        #[cfg(feature = "boring")]
        let new_policy = || {
            let mut store = X509StoreBuilder::new().unwrap();
            for certificate in &auth.cert_chain {
                store
                    .add_cert(X509::from_der(certificate).unwrap())
                    .unwrap();
            }
            TlsClientConfig::new().with_server_verify_cert_store(Arc::new(store.build()))
        };
        #[cfg(not(feature = "boring"))]
        let new_policy = || TlsClientConfig::new().with_modify_rustls_config(Ok);
        let policy = new_policy();
        for _ in 0..3 {
            let request = origin.request();
            request.extensions().extend(policy.as_extensions());
            assert_eq!(complete(&client, request).await.1, version);
            assert_eq!(origin.accepted.load(Ordering::SeqCst), 1);
        }
        // Replacing a hook/store cannot borrow a connection authenticated under
        // the previous instance, even if the callback happens to do the same work.
        let replacement = new_policy();
        for _ in 0..2 {
            let request = origin.request();
            request.extensions().extend(replacement.as_extensions());
            assert_eq!(complete(&client, request).await.1, version);
            assert_eq!(origin.accepted.load(Ordering::SeqCst), 2);
        }
        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(complete(&client, origin.request()).await.1, version);
        assert_eq!(origin.accepted.load(Ordering::SeqCst), 3);
        drop(client);
        close_client_endpoint(endpoint).await;
        origin.close().await;
    }
}

#[tokio::test]
async fn custom_quic_transport_validates_negotiation_and_concurrency() {
    for (alpn, required, expected_error) in [
        (
            ApplicationProtocol::HTTP_2,
            Version::HTTP_3,
            Some("QUIC transport did not negotiate the configured HTTP/3 ALPN"),
        ),
        (
            ApplicationProtocol::HTTP_3,
            Version::HTTP_2,
            Some("established transport conflicts with required HTTP version"),
        ),
        (ApplicationProtocol::HTTP_3, Version::HTTP_3, None),
    ] {
        let (auth, tls) = credentials();
        let server_tls = TlsServerConfig::new()
            .with_server_auth(auth)
            .with_alpn([alpn.clone()].into_iter().collect());
        let server = Endpoint::build(WeakScope::detached())
            .with_server_config(
                ServerConfig::try_from_rama_tls(&server_tls, TlsOptions::default()).unwrap(),
            )
            .bind_address(SocketAddress::local_ipv4(0))
            .await
            .unwrap();
        let client = Endpoint::build(WeakScope::detached())
            .bind_address(SocketAddress::local_ipv4(0))
            .await
            .unwrap();
        let client_config = ClientConfig::try_from_rama_tls(
            &tls.with_alpn([alpn].into_iter().collect()),
            TlsOptions::default(),
        )
        .unwrap();
        let connecting = client
            .connect_with(client_config, server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (connection, peer) = timeout(TEST_TIMEOUT, async {
            tokio::join!(connecting, async { server.accept().await.unwrap().await })
        })
        .await
        .unwrap();
        let peer = peer.unwrap();
        let connection = connection.unwrap();
        // Connection metadata cannot replace the actual negotiated QUIC ALPN.
        connection
            .extensions()
            .insert(TargetHttpVersion(Version::HTTP_3));
        connection.extensions().insert(MaxConcurrency::new(100));
        let input = ConnectRequest::new(HostWithPort::localhost_domain_with_port(
            server.local_addr().unwrap().port(),
        ));
        input.extensions.insert(TargetHttpVersion(required));
        let transport = Http3Transport {
            connection: BoxedConnection::new(connection),
            config: Arc::new(Http3Config {
                max_requests: 1,
                max_pushes: 0,
                ..Default::default()
            }),
        };
        let result = timeout(
            TEST_TIMEOUT,
            http_connect::<_, _, Body>(transport, input, WeakScope::detached()),
        )
        .await
        .unwrap();
        if let Some(expected_error) = expected_error {
            let Err(error) = result else {
                panic!("invalid QUIC transport must be rejected");
            };
            assert!(error.to_string().contains(expected_error), "{error}");
        } else {
            let established = result.unwrap();
            assert!(
                !established
                    .conn
                    .extensions()
                    .get_ref::<ConnectionReuse>()
                    .unwrap()
                    .is_reusable(),
                "a custom secure connector without complete policy metadata must not be pooled"
            );
            assert_eq!(
                established
                    .conn
                    .extensions()
                    .get_ref::<NegotiatedTlsParameters>()
                    .unwrap()
                    .application_layer_protocol,
                Some(ApplicationProtocol::HTTP_3),
                "HTTP boundary publishes real handshake metadata for custom QUIC connectors",
            );
            assert_eq!(
                established
                    .conn
                    .extensions()
                    .get_ref::<MaxConcurrency>()
                    .unwrap()
                    .get(),
                1,
                "HTTP configuration must replace stale transport concurrency hints"
            );
        }

        drop(peer);
        client.close(0u32, b"done");
        server.close(0u32, b"done");
        timeout(TEST_TIMEOUT, async {
            tokio::join!(client.shutdown(), server.shutdown());
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn pooled_explicit_target_with_insecure_defaults_cannot_poison_discovery() {
    for (protocol, version) in [("h2", Version::HTTP_2), ("h3", Version::HTTP_3)] {
        let (auth, tls) = credentials();
        let origin = Server::start(auth.clone(), version).await;
        let alternative = Server::start(auth, version).await;
        let cache = AltSvcCache::default();
        let (client, endpoint) = client_with_http3_cache(
            tls.with_server_verify(ServerVerifyMode::Disable),
            cache.clone(),
        )
        .await;

        // Explicit targets are allowed under the caller's insecure policy.
        // Warm the exact pool key that discovery will use for this endpoint.
        let direct = origin.request();
        direct
            .extensions()
            .insert(ConnectorTarget::Authority(alternative.address.into()));
        direct.extensions().insert(TargetHttpVersion(version));
        assert_eq!(complete(&client, direct).await.1, version);
        assert_eq!(alternative.request_count(), 1);
        seed(
            &cache,
            &origin.origin(),
            &format!("{protocol}=\"{}\"", alternative.address),
        );
        let snapshot = cache.lookup(&origin.origin()).unwrap();

        for _ in 0..2 {
            let request = origin.request();
            request.extensions().insert(TargetHttpVersion(version));
            assert_eq!(complete(&client, request).await.1, version);
            assert!(cache.is_usable(&snapshot, 0));
        }
        assert_eq!(origin.request_count(), 2);
        assert_eq!(
            alternative.request_count(),
            1,
            "an advertisement requires origin authentication even on a pool hit"
        );
        let direct = origin.request();
        direct
            .extensions()
            .insert(ConnectorTarget::Authority(alternative.address.into()));
        direct.extensions().insert(TargetHttpVersion(version));
        assert_eq!(complete(&client, direct).await.1, version);
        assert_eq!(alternative.request_count(), 2);
        assert_eq!(
            alternative.accepted.load(Ordering::SeqCst),
            1,
            "discovery must retain connections valid for explicit targets"
        );
        drop(client);
        close_client_endpoint(endpoint).await;
        origin.close().await;
        alternative.close().await;
    }
}

#[derive(Debug)]
struct CountingQuicProvider {
    inner: Arc<dyn QuicClientConfigProvider>,
    configurations: AtomicUsize,
    opaque: bool,
}

impl TlsClientConfigProvider for CountingQuicProvider {
    fn pool_id(&self, extensions: &Extensions) -> Option<TlsPoolId> {
        if self.opaque {
            Some(TlsPoolId::non_reusable())
        } else {
            self.inner.pool_id(extensions)
        }
    }

    fn pool_classifier(&self) -> ReuseKey {
        ReuseKey::from_bits::<Self>(self.opaque.into()).and(self.inner.pool_classifier())
    }

    fn authenticates_server(&self, extensions: &Extensions) -> bool {
        self.inner.authenticates_server(extensions)
    }
}

impl QuicClientConfigProvider for CountingQuicProvider {
    fn peer_matches_name(
        &self,
        extensions: &Extensions,
        leaf: &CertificateDer<'_>,
        name: &ServerName,
    ) -> bool {
        self.inner.peer_matches_name(extensions, leaf, name)
    }

    fn acquire_client_config(
        &self,
        request: ClientConfigRequest<'_>,
    ) -> Result<Option<ClientConfig>, TlsConfigError> {
        acquire_cached_client_config(self, request)
    }

    fn acquire_client_config_async<'a>(
        &'a self,
        request: ClientConfigRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ClientConfig>, TlsConfigError>> {
        Box::pin(future::ready(self.acquire_client_config(request)))
    }

    fn allows_early_data(&self, _extensions: &Extensions) -> bool {
        true
    }

    fn client_config(
        &self,
        config: &TlsClientConfig,
        options: TlsOptions,
    ) -> Result<ClientConfig, TlsConfigError> {
        self.configurations.fetch_add(1, Ordering::SeqCst);
        self.inner.client_config(config, options)
    }
}

async fn check_http3_connector_resumption(provider: Arc<dyn QuicClientConfigProvider>) {
    timeout(TEST_TIMEOUT, async {
        let (auth, tls) = credentials();
        let tls = tls.with_client_auth(ClientAuth::Single(ClientAuthData {
            private_key: auth.private_key.clone_key(),
            cert_chain: auth.cert_chain.clone(),
        }));
        let server = Server::start(auth, Version::HTTP_3).await;
        for opaque in [false, true] {
            let provider = Arc::new(CountingQuicProvider {
                inner: provider.clone(),
                configurations: AtomicUsize::new(0),
                opaque,
            });
            let endpoint =
                Endpoint::bind_client(WeakScope::detached(), SocketAddress::local_ipv4(0))
                    .await
                    .unwrap();
            let connector = Http3Connector::builder(WeakScope::detached())
                .with_endpoint(endpoint.clone())
                .with_tls_config(tls.clone())
                .with_tls_provider(provider.clone())
                .build()
                .await
                .unwrap();
            for (capture, resumed) in [
                (false, false),
                (false, true),
                (true, false),
                (true, true),
                (false, true),
            ] {
                let input = ConnectRequest::new(HostWithPort::localhost_domain_with_port(
                    server.address.port(),
                ))
                .with_application_protocol(Protocol::HTTPS);
                input
                    .extensions
                    .insert(ConnectorTarget::Authority(server.address.into()));
                if capture {
                    input.extensions.insert(TlsStoreServerCertChain(true));
                }
                // Clones must share session state as well as the UDP endpoint.
                let established = connector.clone().serve(input).await.unwrap();
                let connection = established.conn.connection.clone();
                assert_eq!(
                    connection
                        .extensions()
                        .get_ref::<NegotiatedTlsParameters>()
                        .unwrap()
                        .resumed,
                    Some(resumed && !opaque)
                );
                let established = http_connect::<_, _, Body>(
                    established.conn,
                    established.input,
                    WeakScope::detached(),
                )
                .await
                .unwrap();
                let response = established.conn.serve(server.request()).await.unwrap();
                response.into_body().collect().await.unwrap();
                connection.close(0u32.into(), b"fresh connection next time");
            }
            assert_eq!(
                provider.configurations.load(Ordering::SeqCst),
                if opaque { 5 } else { 2 }
            );
            drop(connector);
            close_client_endpoint(endpoint).await;
        }
        server.close().await;
    })
    .await
    .unwrap();
}

async fn check_http3_config_cache_tracks_mutated_defaults(
    provider: Arc<dyn QuicClientConfigProvider>,
) {
    timeout(TEST_TIMEOUT, async {
        let (auth, _) = credentials();
        let client_auth = ClientAuth::Single(ClientAuthData {
            private_key: auth.private_key.clone_key(),
            cert_chain: auth.cert_chain.clone(),
        });
        let server = Server::start(auth, Version::HTTP_3).await;
        let endpoint = Endpoint::bind_client(WeakScope::detached(), SocketAddress::local_ipv4(0))
            .await
            .unwrap();
        let connector = Http3Connector::builder(WeakScope::detached())
            .with_endpoint(endpoint.clone())
            .with_tls_config(
                TlsClientConfig::default_http()
                    .with_client_auth(client_auth)
                    .with_server_verify(ServerVerifyMode::Disable),
            )
            .with_tls_provider(provider)
            .build()
            .await
            .unwrap();
        let input = || {
            let input = ConnectRequest::new(HostWithPort::localhost_domain_with_port(
                server.address.port(),
            ))
            .with_application_protocol(Protocol::HTTPS);
            input
                .extensions
                .insert(ConnectorTarget::Authority(server.address.into()));
            input
        };
        let connection = connector.serve(input()).await.unwrap().conn.connection;
        connection.close(0u32.into(), b"warm insecure config");
        let clone = connector.clone();
        clone
            .tls_config()
            .as_extensions()
            .insert(TlsServerVerify(ServerVerifyMode::Auto));
        assert!(
            clone.serve(input()).await.is_err(),
            "cached disabled verification must never satisfy authenticated defaults"
        );
        let connection = connector.serve(input()).await.unwrap().conn.connection;
        connection.close(0u32.into(), b"original clone still disables verification");
        connector
            .tls_config()
            .as_extensions()
            .insert(TlsServerVerify(ServerVerifyMode::Auto));
        assert!(
            connector.serve(input()).await.is_err(),
            "mutating the original defaults must invalidate cached crypto too"
        );
        drop(clone);
        drop(connector);
        close_client_endpoint(endpoint).await;
        server.close().await;
    })
    .await
    .unwrap();
}

#[cfg(all(feature = "rustls", any(feature = "ring", feature = "aws-lc")))]
#[tokio::test]
async fn http3_connector_rustls_cache_tracks_mutated_defaults() {
    check_http3_config_cache_tracks_mutated_defaults(rustls_tls_provider().unwrap()).await;
}

#[cfg(feature = "boring")]
#[tokio::test]
async fn http3_connector_boring_cache_tracks_mutated_defaults() {
    check_http3_config_cache_tracks_mutated_defaults(Arc::new(BoringTlsProvider::new())).await;
}

#[cfg(all(feature = "rustls", any(feature = "ring", feature = "aws-lc")))]
#[tokio::test]
async fn http3_connector_rustls_reuses_compatible_resumption_state() {
    check_http3_connector_resumption(rustls_tls_provider().unwrap()).await;
}

#[cfg(feature = "boring")]
#[tokio::test]
async fn http3_connector_boring_reuses_compatible_resumption_state() {
    check_http3_connector_resumption(Arc::new(BoringTlsProvider::new())).await;
}

#[tokio::test]
async fn http3_pool_opens_another_connection_when_response_body_holds_peer_credit() {
    check_http3_busy_peer_credit(false).await;
}

#[tokio::test]
async fn http3_pool_opens_another_connection_after_early_response_while_upload_stays_open() {
    check_http3_busy_peer_credit(true).await;
}

async fn check_http3_busy_peer_credit(early_response: bool) {
    let (auth, tls) = credentials();
    let scope = WeakScope::detached();
    let config = TlsServerConfig::new()
        .with_server_auth(auth)
        .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
    let mut server_config =
        ServerConfig::try_from_rama_tls(&config, TlsOptions::default()).unwrap();
    let mut transport = TransportConfig::default();
    transport.set_max_concurrent_bidi_streams(1u32);
    server_config.set_transport_config(Arc::new(transport));
    let endpoint = Endpoint::build(scope.clone())
        .with_server_config(server_config)
        .bind_address(SocketAddress::local_ipv4(0))
        .await
        .unwrap();
    let address = endpoint.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let handler = service_fn({
        let release = release.clone();
        move |request: Request| {
            let release = release.clone();
            async move {
                let body = if request.uri().path().is_some_and(|path| path == "/hold") {
                    if early_response {
                        spawn(async move {
                            let _body = request.into_body();
                            release.notified().await;
                        });
                        Body::from("answered early")
                    } else {
                        Body::from_frame_stream(
                            stream::pending::<Result<Frame<Bytes>, Infallible>>(),
                        )
                    }
                } else {
                    Body::from("delivered")
                };
                Ok::<_, Infallible>(Response::new(body))
            }
        }
    });
    let task = spawn({
        let endpoint = endpoint.clone();
        let accepted = accepted.clone();
        let server = HttpServer::new_http3(scope.clone());
        async move {
            while let Some(incoming) = endpoint.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let server = server.clone();
                let handler = handler.clone();
                spawn(async move {
                    if let Ok(connection) = incoming.await {
                        _ = server.serve(connection, handler).await;
                    }
                });
            }
        }
    });
    let (client, client_endpoint) = client_with_http3(tls).await;
    let request = |path: &str| {
        Request::builder()
            .version(Version::HTTP_3)
            .uri(format!("https://localhost:{}{path}", address.port()))
            .body(if early_response && path == "/hold" {
                Body::from_frame_stream(stream::pending::<Result<Frame<Bytes>, Infallible>>())
            } else {
                Body::empty()
            })
            .unwrap()
    };
    // A long-lived response occupies the peer's only granted request stream.
    let held = timeout(TEST_TIMEOUT, client.serve(request("/hold")))
        .await
        .unwrap()
        .unwrap();
    let held = if early_response {
        assert_eq!(
            timeout(TEST_TIMEOUT, held.into_body().collect())
                .await
                .unwrap()
                .unwrap()
                .to_bytes(),
            "answered early"
        );
        None
    } else {
        Some(held)
    };
    // No yield between completing the first response and checking out again:
    // correctness must not depend on an asynchronous capacity mirror.
    let second = timeout(TEST_TIMEOUT, client.serve(request("/second"))).await;
    let response = second.expect("second checkout").expect("second response");
    assert_eq!(response.version(), Version::HTTP_3);
    assert_eq!(
        timeout(TEST_TIMEOUT, response.into_body().collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes(),
        "delivered"
    );
    drop(held);
    release.notify_waiters();
    close_client_endpoint(client_endpoint).await;
    endpoint.close(0u32, b"done");
    task.abort();
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "second request uses another connection"
    );
}
