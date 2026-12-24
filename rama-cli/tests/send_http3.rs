//! Exercise `rama send` through its executable against local HTTP servers.

#![cfg(test)]

use parking_lot::Mutex;
use rama::{
    Layer,
    bytes::Bytes,
    crypto::pem::PemEncode as _,
    futures::stream,
    graceful::{Scope, WeakScope},
    http::{
        Body, HeaderMap, Request, Response, StatusCode, Version,
        body::{Frame, util::BodyExt as _},
        header,
        layer::{error_handling::ErrorHandlerLayer, proxy_auth::ProxyAuthLayer},
        server::HttpServer,
    },
    layer::{AddInputExtensionLayer, MapInputLayer},
    net::{
        address::SocketAddress, mode::DnsResolveIpMode, socket::bind_shared_port,
        tls::ApplicationProtocol, uri::Uri, user::credentials::basic,
    },
    proxy::masque::connect_udp::{ConnectUdpService, DestinationScopePolicy, OUTER_INITIAL_MTU},
    quic::{
        Endpoint, ServerConfig, TransportConfig,
        proto::{
            Version as QuicVersion,
            version::{ServerVersionPolicy, VersionPreference},
        },
        tls::TlsOptions,
    },
    service::service_fn,
    tcp::{TcpStream, server::TcpListener},
    tls::{
        boring::server::TlsAcceptorLayer,
        server::{GeneratedServerAuthConfig, ServerAuthData, TlsServerConfig},
    },
    utils::fs::{TempDir, tempdir},
};
use std::{
    collections::VecDeque,
    convert::Infallible,
    error::Error,
    fmt::Display,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Output,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    fs,
    io::{AsyncReadExt as _, AsyncWriteExt as _, copy_bidirectional},
    net::{TcpListener as TokioTcpListener, TcpStream as TokioTcpStream, UdpSocket},
    process::Command,
    sync::oneshot,
    task::JoinHandle,
    time::timeout,
};

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;
const DEADLINE: Duration = Duration::from_secs(20);

struct Fixture {
    directory: TempDir,
    ca: PathBuf,
    auth: ServerAuthData,
}

impl Fixture {
    async fn new() -> TestResult<Self> {
        let directory = tempdir()?;
        let auth = ServerAuthData::new_generated(GeneratedServerAuthConfig::default())?;
        let ca = directory.path().join("ca.pem");
        let mut pem = Vec::new();
        for cert in &auth.cert_chain {
            pem.extend_from_slice(cert.to_pem().as_bytes());
        }
        fs::write(&ca, pem).await?;
        Ok(Self {
            directory,
            ca,
            auth,
        })
    }

    /// Send with the destination trusted through `--cacert`.
    async fn send(&self, url: impl Display, args: &[&str]) -> TestResult<Output> {
        let mut command = self.command(url, args);
        command.arg("--cacert").arg(&self.ca);
        Ok(timeout(DEADLINE, command.output()).await??)
    }

    /// A `rama send` invocation isolated from the caller's proxy and trust
    /// environment, without trusting the fixture CA.
    fn command(&self, url: impl Display, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rama"));
        let no_proxy = if args.contains(&"--proxy") { "" } else { "*" };
        command
            .kill_on_drop(true)
            .stdin(std::process::Stdio::null())
            .arg("send")
            .arg(url.to_string())
            .args(args)
            .arg("--trace")
            .arg(self.directory.path().join("trace.log"))
            .env("NO_PROXY", no_proxy)
            .env("no_proxy", no_proxy)
            .env("RUST_LOG", "off")
            .env("NO_COLOR", "1");
        for variable in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "SSL_CERT_EXTRA_FILE",
            "SSL_CERT_EXTRA_DIR",
        ] {
            command.env_remove(variable);
        }
        command
    }
}

#[derive(Default)]
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Option<Body>,
}

impl Reply {
    fn redirect(alternative: Option<SocketAddr>) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(header::LOCATION, "/next".parse().unwrap());
        if let Some(address) = alternative {
            headers.insert(
                header::ALT_SVC,
                format!("h3=\":{}\"; ma=60", address.port())
                    .parse()
                    .unwrap(),
            );
        }
        Self {
            status: StatusCode::FOUND,
            headers,
            body: None,
        }
    }
}

#[derive(Debug)]
struct Observation {
    version: Version,
    authority: String,
    body: Bytes,
}

struct Server {
    address: SocketAddr,
    endpoint: Option<Endpoint>,
    requests: Arc<Mutex<Vec<Observation>>>,
    replies: Arc<Mutex<VecDeque<Reply>>>,
    accepted: Arc<AtomicUsize>,
    /// Original and negotiated QUIC version of every accepted connection.
    negotiated: Arc<Mutex<Vec<(QuicVersion, QuicVersion)>>>,
    stop: oneshot::Sender<()>,
    shutdown: Scope,
    task: JoinHandle<()>,
}

impl Server {
    async fn start(auth: ServerAuthData, version: Version) -> TestResult<Self> {
        Self::start_with_alpn(auth, version, ApplicationProtocol::HTTP_3).await
    }

    async fn start_with_alpn(
        auth: ServerAuthData,
        version: Version,
        quic_alpn: ApplicationProtocol,
    ) -> TestResult<Self> {
        Self::start_with_quic_versions(auth, version, quic_alpn, ServerVersionPolicy::new()).await
    }

    async fn start_with_quic_versions(
        auth: ServerAuthData,
        version: Version,
        quic_alpn: ApplicationProtocol,
        versions: ServerVersionPolicy,
    ) -> TestResult<Self> {
        let (stop, stopped) = oneshot::channel::<()>();
        let shutdown = Scope::new().with_signal(stopped);
        let scope = shutdown.clone_weak();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let replies = Arc::new(Mutex::new(VecDeque::<Reply>::new()));
        let accepted = Arc::new(AtomicUsize::new(0));
        let negotiated = Arc::new(Mutex::new(Vec::new()));
        let handler = service_fn({
            let requests = requests.clone();
            let replies = replies.clone();
            move |request: Request| {
                let requests = requests.clone();
                let replies = replies.clone();
                async move {
                    let version = request.version();
                    let authority = request
                        .uri()
                        .authority()
                        .map(|authority| authority.to_string())
                        .or_else(|| {
                            request
                                .headers()
                                .get(header::HOST)
                                .map(|value| value.to_str().unwrap().to_owned())
                        })
                        .unwrap();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    requests.lock().push(Observation {
                        version,
                        authority,
                        body: body.clone(),
                    });
                    let reply = replies.lock().pop_front().unwrap_or_default();
                    let mut response = Response::new(reply.body.unwrap_or_else(|| {
                        if body.is_empty() {
                            Body::from("hello from rama")
                        } else {
                            Body::from(body)
                        }
                    }));
                    *response.status_mut() = reply.status;
                    *response.headers_mut() = reply.headers;
                    Ok::<_, Infallible>(response)
                }
            }
        });
        let tls = TlsServerConfig::new().with_server_auth(auth);
        if version == Version::HTTP_3 {
            let tls = tls.with_alpn([quic_alpn].into_iter().collect());
            let endpoint = Endpoint::build(scope.clone())
                .with_server_config(
                    ServerConfig::try_from_rama_tls(&tls, TlsOptions::default())?
                        .with_versions(versions),
                )
                .bind_address(SocketAddress::local_ipv4(0))
                .await?;
            let address = endpoint.local_addr()?;
            let task = tokio::spawn({
                let endpoint = endpoint.clone();
                let accepted = accepted.clone();
                let negotiated = negotiated.clone();
                let server = HttpServer::new_http3(scope.clone());
                async move {
                    while let Some(mut incoming) = endpoint.accept().await {
                        accepted.fetch_add(1, Ordering::Relaxed);
                        let server = server.clone();
                        let handler = handler.clone();
                        let negotiated = negotiated.clone();
                        scope.try_hold().unwrap().into_spawn_task(async move {
                            // Compatible version negotiation needs the whole ClientHello, which
                            // can span several Initials; accepting earlier keeps the client's version.
                            if incoming.client_hello().await.is_err() {
                                return;
                            }
                            if let Ok(connection) = incoming.await {
                                negotiated
                                    .lock()
                                    .push((connection.original_version(), connection.version()));
                                server.serve(connection, handler).await.unwrap_or_default();
                            }
                        });
                    }
                }
            });
            return Ok(Self {
                address,
                endpoint: Some(endpoint),
                requests,
                replies,
                accepted,
                negotiated,
                stop,
                shutdown,
                task,
            });
        }
        let tls = if version == Version::HTTP_2 {
            tls.with_alpn_http_2()
        } else {
            tls.with_alpn_http_1()
        };
        let listener =
            TcpListener::bind_address(SocketAddress::local_ipv4(0), scope.clone()).await?;
        let address = listener.local_addr()?;
        let service = (
            MapInputLayer::new({
                let accepted = accepted.clone();
                move |stream: TcpStream| {
                    accepted.fetch_add(1, Ordering::Relaxed);
                    stream
                }
            }),
            TlsAcceptorLayer::new(tls),
        )
            .into_layer(HttpServer::auto(scope).service(handler));
        let task = tokio::spawn(listener.serve(service));
        Ok(Self {
            address,
            endpoint: None,
            requests,
            replies,
            accepted,
            negotiated,
            stop,
            shutdown,
            task,
        })
    }

    fn url(&self) -> String {
        format!("https://localhost:{}/", self.address.port())
    }

    fn reply(&self, reply: Reply) {
        self.replies.lock().push_back(reply);
    }

    async fn close(self) -> TestResult {
        self.stop.send(()).unwrap_or_default();
        if let Some(endpoint) = self.endpoint {
            endpoint.close(0u32, b"test complete");
            timeout(DEADLINE, endpoint.shutdown()).await?;
        }
        self.shutdown.with_grace(DEADLINE).join().await?;
        self.task.await?;
        Ok(())
    }
}

fn succeeded(output: &Output) {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn failed(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn quic_diagnostics_report_the_negotiated_version_and_live_path() -> TestResult {
    let fixture = Fixture::new().await?;
    let versions = ServerVersionPolicy::new()
        .try_with_preference(VersionPreference::Prefer(vec![QuicVersion::V2]))?;
    let server = Server::start_with_quic_versions(
        fixture.auth.clone(),
        Version::HTTP_3,
        ApplicationProtocol::HTTP_3,
        versions,
    )
    .await?;
    let output = fixture
        .send(server.url(), &["--http3", "--ipv4", "--verbose"])
        .await?;
    succeeded(&output);
    assert_eq!(output.stdout, b"hello from rama");
    let stderr = String::from_utf8(output.stderr)?;
    assert!(
        stderr.contains("* QUIC version: QUICv2 (0x6b3343cf)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("* QUIC initial version: QUICv1 (0x00000001)"),
        "{stderr}"
    );
    assert_eq!(
        *server.negotiated.lock(),
        [(QuicVersion::V1, QuicVersion::V2)],
        "{stderr}"
    );
    let path = stderr
        .lines()
        .find_map(|line| line.strip_prefix("* QUIC path at establishment: RTT "))
        .ok_or("missing live QUIC path diagnostic")?;
    let (rtt, mtu) = path
        .split_once(" ms, UDP payload MTU ")
        .ok_or("invalid path diagnostic")?;
    assert!(rtt.parse::<f64>()? >= 0.);
    assert!(
        mtu.strip_suffix(" bytes")
            .ok_or("missing MTU unit")?
            .parse::<u16>()?
            >= 1200
    );
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn explicit_h3_get_streamed_post_resolve_and_diagnostics() -> TestResult {
    let fixture = Fixture::new().await?;
    let server = Server::start(fixture.auth.clone(), Version::HTTP_3).await?;
    let har = fixture.directory.path().join("capture.har");
    let resolve = format!("localhost:{}:127.0.0.1", server.address.port());
    let output = fixture
        .send(
            server.url(),
            &[
                "--http3",
                "--ipv4",
                "--resolve",
                &resolve,
                "--verbose",
                "--har",
                har.to_str().unwrap(),
            ],
        )
        .await?;
    succeeded(&output);
    assert_eq!(output.stdout, b"hello from rama");
    let stderr = String::from_utf8(output.stderr)?;
    assert!(
        stderr.contains("* Connection established over QUIC/UDP to peer with IPv4: 127.0.0.1"),
        "{stderr}"
    );
    assert!(
        stderr.contains("* QUIC version: QUICv1 (0x00000001)"),
        "{stderr}"
    );
    assert!(!stderr.contains("* QUIC initial version:"), "{stderr}");
    assert!(
        stderr.contains("* QUIC path at establishment: RTT "),
        "{stderr}"
    );
    let version_line = format!("* using {:?}", Version::HTTP_3);
    assert!(stderr.lines().any(|line| line == version_line), "{stderr}");
    let alpn_line = format!("* ALPN: server selected {}", ApplicationProtocol::HTTP_3);
    assert!(stderr.lines().any(|line| line == alpn_line), "{stderr}");
    assert!(
        !stderr.contains(&format!("[{:?}]", Version::HTTP_2)),
        "{stderr}"
    );
    let har: serde_json::Value = serde_json::from_slice(&fs::read(har).await?)?;
    assert_eq!(
        har["log"]["entries"][0]["response"]["httpVersion"],
        "HTTP/3"
    );

    let body = fixture.directory.path().join("upload.txt");
    fs::write(&body, b"streamed h3 upload").await?;
    let data = format!("@{}", body.display());
    let output = fixture
        .send(server.url(), &["--http3", "--data", &data])
        .await?;
    succeeded(&output);
    assert_eq!(output.stdout, b"streamed h3 upload");
    {
        let requests = server.requests.lock();
        assert_eq!(requests.len(), 2);
        assert!(
            requests
                .iter()
                .all(|request| request.version == Version::HTTP_3
                    && request.authority == format!("localhost:{}", server.address.port()))
        );
        assert_eq!(requests[1].body, Bytes::from_static(b"streamed h3 upload"));
    }
    server.close().await
}

#[tokio::test]
async fn redirects_discover_h3_and_reuse_its_connection() -> TestResult {
    let fixture = Fixture::new().await?;
    let origin = Server::start(fixture.auth.clone(), Version::HTTP_2).await?;
    let alternative = Server::start(fixture.auth.clone(), Version::HTTP_3).await?;
    origin.reply(Reply::redirect(Some(alternative.address)));
    alternative.reply(Reply::redirect(None));
    let output = fixture.send(origin.url(), &["--location"]).await?;
    succeeded(&output);
    assert_eq!(output.stdout, b"hello from rama");
    assert_eq!(origin.requests.lock().len(), 1);
    assert_eq!(alternative.requests.lock().len(), 2);
    assert_eq!(alternative.accepted.load(Ordering::Relaxed), 1);

    let output = fixture.send(origin.url(), &[]).await?;
    succeeded(&output);
    assert_eq!(origin.requests.lock().len(), 2);
    assert_eq!(alternative.requests.lock().len(), 2);
    origin.close().await?;
    alternative.close().await
}

#[tokio::test]
async fn alternative_services_respect_explicit_versions() -> TestResult {
    let fixture = Fixture::new().await?;
    let origin = Server::start(fixture.auth.clone(), Version::HTTP_2).await?;
    let alternative = Server::start(fixture.auth.clone(), Version::HTTP_3).await?;

    origin.reply(Reply::redirect(Some(alternative.address)));
    let output = fixture
        .send(origin.url(), &["--location", "--http2"])
        .await?;
    succeeded(&output);
    assert_eq!(output.stdout, b"hello from rama");
    assert_eq!(origin.requests.lock().len(), 2);
    assert!(alternative.requests.lock().is_empty());
    assert_eq!(alternative.accepted.load(Ordering::Relaxed), 0);

    origin.close().await?;
    alternative.close().await
}

#[tokio::test]
async fn h3_response_trailers_complete_the_streamed_body() -> TestResult {
    let fixture = Fixture::new().await?;
    let server = Server::start(fixture.auth.clone(), Version::HTTP_3).await?;
    let mut trailers = HeaderMap::new();
    trailers.insert("x-complete", "yes".parse()?);
    server.reply(Reply {
        body: Some(Body::from_frame_stream(stream::iter([
            Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"streamed "))),
            Ok(Frame::data(Bytes::from_static(b"response"))),
            Ok(Frame::trailers(trailers)),
        ]))),
        ..Default::default()
    });
    let output = fixture.send(server.url(), &["--http3"]).await?;
    succeeded(&output);
    assert_eq!(output.stdout, b"streamed response");
    assert_eq!(server.requests.lock().len(), 1);
    server.close().await
}

#[tokio::test]
async fn h2_alternatives_default_on_with_explicit_opt_out() -> TestResult {
    let fixture = Fixture::new().await?;
    let origin = Server::start(fixture.auth.clone(), Version::HTTP_2).await?;
    let alternative = Server::start(fixture.auth.clone(), Version::HTTP_2).await?;

    for (args, expected_alternative_requests) in [
        (vec!["--location"], 1),
        (vec!["--location", "--no-alt-svc"], 1),
    ] {
        let mut redirect = Reply::redirect(None);
        redirect.headers.insert(
            header::ALT_SVC,
            format!("h2=\":{}\"; ma=60", alternative.address.port()).parse()?,
        );
        origin.reply(redirect);
        let output = fixture.send(origin.url(), &args).await?;
        succeeded(&output);
        assert_eq!(output.stdout, b"hello from rama");
        assert_eq!(
            alternative.requests.lock().len(),
            expected_alternative_requests
        );
    }

    origin.close().await?;
    alternative.close().await
}

#[tokio::test]
async fn failed_alternative_authentication_falls_back_to_verified_origin() -> TestResult {
    let fixture = Fixture::new().await?;
    let origin = Server::start(fixture.auth.clone(), Version::HTTP_2).await?;
    let untrusted = Server::start(
        ServerAuthData::new_generated(Default::default())?,
        Version::HTTP_3,
    )
    .await?;
    origin.reply(Reply::redirect(Some(untrusted.address)));
    let output = fixture.send(origin.url(), &["--location"]).await?;
    succeeded(&output);
    assert_eq!(origin.requests.lock().len(), 2);
    assert!(untrusted.requests.lock().is_empty());
    let output = fixture
        .send(untrusted.url(), &["--http3", "--insecure"])
        .await?;
    succeeded(&output);
    origin.close().await?;
    untrusted.close().await
}

#[tokio::test]
async fn unavailable_h3_obeys_explicit_version_and_connection_deadline() -> TestResult {
    let fixture = Fixture::new().await?;
    let origin = Server::start(fixture.auth.clone(), Version::HTTP_11).await?;
    // Retain a silent UDP socket so failure is a timeout on every platform.
    let silent = UdpSocket::bind(SocketAddr::from(SocketAddress::local_ipv4(0))).await?;
    let address = silent.local_addr()?;
    origin.reply(Reply::redirect(Some(address)));
    let output = fixture
        .send(
            origin.url(),
            &["--location", "--connect-timeout", "1", "--max-time", "5"],
        )
        .await?;
    succeeded(&output);
    assert_eq!(origin.requests.lock().len(), 2);
    let output = fixture
        .send(
            format!("https://localhost:{}/", address.port()),
            &["--http3", "--connect-timeout", "1", "--max-time", "2"],
        )
        .await?;
    failed(&output);
    let output = fixture
        .send(
            origin.url(),
            &["--http3", "--connect-timeout", "1", "--max-time", "2"],
        )
        .await?;
    failed(&output);
    assert_eq!(
        origin.requests.lock().len(),
        2,
        "explicit H3 must not send an HTTP/1 request"
    );
    let output = fixture
        .send(
            format!("https://localhost:{}/", address.port()),
            &["--http3", "--max-time", "0.2"],
        )
        .await?;
    failed(&output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("max timeout"));
    origin.close().await
}

// Filesystem paths are not URI text: Windows drive paths need a leading
// slash, and names can contain spaces or URI delimiters.
fn local_file_uri(path: &Path) -> Uri {
    let mut path = path
        .to_str()
        .expect("UTF-8 fixture path")
        .replace('\\', "/");
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    "file://".parse::<Uri>().unwrap().with_path(path)
}

#[test]
fn local_file_uri_encodes_windows_and_unix_paths() {
    for (path, expected) in [
        (
            r"C:\Users\rama user\local #1.txt",
            "file:///C:/Users/rama%20user/local%20%231.txt",
        ),
        ("/tmp/local #1.txt", "file:///tmp/local%20%231.txt"),
    ] {
        assert_eq!(local_file_uri(Path::new(path)).to_string(), expected);
    }
}

#[tokio::test]
async fn h1_h2_tls_limits_and_local_uri_schemes_remain_usable() -> TestResult {
    let fixture = Fixture::new().await?;
    for (version, flag) in [
        (Version::HTTP_11, "--http1.1"),
        (Version::HTTP_2, "--http2"),
    ] {
        let server = Server::start(fixture.auth.clone(), version).await?;
        let output = fixture
            .send(server.url(), &[flag, "--tls-max", "1.2", "--verbose"])
            .await?;
        succeeded(&output);
        assert_eq!(server.requests.lock()[0].version, version);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("* Connection established over TCP to peer with IPv4: 127.0.0.1"),
            "{stderr}"
        );
        assert!(!stderr.contains("* QUIC"), "{stderr}");
        let expected = format!("* using {version:?}");
        assert!(stderr.lines().any(|line| line == expected), "{stderr}");
        if version == Version::HTTP_2 {
            assert!(stderr.contains(&format!("[{version:?}]")), "{stderr}");
        }
        let output = fixture.send(server.url(), &["--tls-max", "1.2"]).await?;
        succeeded(&output);
        assert_eq!(server.requests.lock()[1].version, version);
        server.close().await?;
    }
    let output = fixture.send("data:text/plain,local-data", &[]).await?;
    succeeded(&output);
    assert_eq!(output.stdout, b"local-data");
    let file = fixture.directory.path().join("local #1.txt");
    fs::write(&file, b"local-file").await?;
    let output = fixture.send(local_file_uri(&file), &[]).await?;
    succeeded(&output);
    assert_eq!(output.stdout, b"local-file");
    Ok(())
}

#[tokio::test]
async fn explicit_h3_rejects_wrong_alpn_and_incompatible_tls() -> TestResult {
    let fixture = Fixture::new().await?;
    let server = Server::start_with_alpn(
        fixture.auth.clone(),
        Version::HTTP_3,
        ApplicationProtocol::HTTP_2,
    )
    .await?;
    let output = fixture
        .send(server.url(), &["--http3", "--connect-timeout", "2"])
        .await?;
    failed(&output);
    assert!(server.requests.lock().is_empty());
    server.close().await?;
    let server = Server::start(fixture.auth.clone(), Version::HTTP_3).await?;
    let output = fixture
        .send(server.url(), &["--http3", "--tls-max", "1.2"])
        .await?;
    failed(&output);
    assert!(server.requests.lock().is_empty());
    let output = fixture
        .send(
            server.url().replacen("https://", "http://", 1),
            &["--http3"],
        )
        .await?;
    failed(&output);
    assert!(server.requests.lock().is_empty());
    server.close().await
}

#[tokio::test]
async fn explicit_h3_never_bypasses_an_explicit_proxy() -> TestResult {
    let fixture = Fixture::new().await?;
    let origin = Server::start(fixture.auth.clone(), Version::HTTP_3).await?;
    let proxy = TokioTcpListener::bind(SocketAddr::from(SocketAddress::local_ipv4(0))).await?;
    // A plain HTTP proxy offers no CONNECT-UDP tunnel, so it is refused, untouched.
    let proxy_url = format!("http://{}", proxy.local_addr()?);
    let output = fixture
        .send(origin.url(), &["--http3", "--proxy", &proxy_url])
        .await?;
    failed(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("connect-udp connector serves connect-udp proxies only"),
        "{proxy_url}: {stderr}"
    );
    assert!(origin.requests.lock().is_empty(), "{proxy_url}");
    assert_eq!(origin.accepted.load(Ordering::Relaxed), 0, "{proxy_url}");
    timeout(Duration::from_millis(20), proxy.accept())
        .await
        .unwrap_err();
    origin.close().await
}

#[tokio::test]
async fn default_h3_discovery_falls_back_through_the_configured_proxy() -> TestResult {
    let fixture = Fixture::new().await?;
    let origin = Server::start(fixture.auth.clone(), Version::HTTP_2).await?;
    // Observe both transports: even a failed direct dial must be caught.
    let (alternative, alternative_udp) =
        bind_shared_port(SocketAddress::local_ipv4(0), async |address| {
            let tcp = TokioTcpListener::bind(address.into_std()).await?;
            let udp = UdpSocket::bind(address.into_std()).await?;
            Ok((tcp, udp))
        })
        .await?;
    origin.reply(Reply::redirect(Some(alternative.local_addr()?)));

    let proxy = TokioTcpListener::bind(SocketAddr::from(SocketAddress::local_ipv4(0))).await?;
    let proxy_url = format!("http://{}", proxy.local_addr()?);
    let origin_address = origin.address;
    let proxy_task = tokio::spawn(async move {
        let (mut client, _) = proxy.accept().await?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await?);
        }
        let head = String::from_utf8(head)?;
        assert!(
            head.starts_with(&format!(
                "CONNECT localhost:{} HTTP/1.1\r\n",
                origin_address.port()
            )),
            "{head}"
        );
        let mut upstream = TokioTcpStream::connect(origin_address).await?;
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;

        // The CLI exits after reading the response; Windows can abort the tunnel
        // instead of closing it cleanly. Response and routing checks below still apply.
        if let Err(error) = copy_bidirectional(&mut client, &mut upstream).await
            && !matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset
            )
        {
            return Err(error.into());
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });

    let output = fixture
        .send(origin.url(), &["--location", "--proxy", &proxy_url])
        .await?;
    succeeded(&output);
    assert_eq!(output.stdout, b"hello from rama");
    assert_eq!(origin.requests.lock().len(), 2);
    assert_eq!(origin.accepted.load(Ordering::Relaxed), 1);
    assert!(
        origin
            .requests
            .lock()
            .iter()
            .all(|request| request.version == Version::HTTP_2)
    );
    timeout(DEADLINE, proxy_task).await???;
    assert_eq!(
        alternative_udp.try_recv(&mut [0; 2048]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    timeout(Duration::from_millis(20), alternative.accept())
        .await
        .unwrap_err();
    origin.close().await
}

#[tokio::test]
async fn extra_environment_roots_are_trusted_next_to_the_platform() -> TestResult {
    let fixture = Fixture::new().await?;
    let server = Server::start(fixture.auth.clone(), Version::HTTP_11).await?;

    let output = timeout(DEADLINE, fixture.command(server.url(), &[]).output()).await??;
    failed(&output);
    let output = timeout(
        DEADLINE,
        fixture
            .command(server.url(), &[])
            .env("SSL_CERT_EXTRA_FILE", &fixture.ca)
            .output(),
    )
    .await??;
    succeeded(&output);
    assert_eq!(server.requests.lock().len(), 1);
    server.close().await
}

#[tokio::test]
async fn https_proxies_are_trusted_through_proxy_cacert() -> TestResult {
    let fixture = Fixture::new().await?;
    // The fixture server stands in for the proxy: reaching it as an HTTP
    // server proves the TLS handshake with the proxy succeeded.
    let proxy = Server::start(fixture.auth.clone(), Version::HTTP_11).await?;
    let proxy_url = format!("https://localhost:{}", proxy.address.port());
    let ca = fixture.ca.to_string_lossy().into_owned();
    let origin = "https://origin.localhost/";

    let output = fixture.send(origin, &["--proxy", &proxy_url]).await?;
    failed(&output);
    assert!(
        proxy.requests.lock().is_empty(),
        "--cacert does not change proxy trust"
    );

    let output = fixture
        .send(origin, &["--proxy", &proxy_url, "--proxy-cacert", &ca])
        .await?;
    assert!(
        !proxy.requests.lock().is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    proxy.close().await
}

/// A MASQUE proxy over HTTP/3 that requires `john` / `secret` and reaches loopback targets.
async fn masque_proxy(scope: WeakScope) -> TestResult<(SocketAddress, Endpoint)> {
    let auth = ServerAuthData::new_generated(GeneratedServerAuthConfig::default())?;
    let service = (
        ErrorHandlerLayer::new(),
        ProxyAuthLayer::new(basic!("john", "secret")),
        AddInputExtensionLayer::new(DnsResolveIpMode::SingleIpV4),
    )
        .into_layer(
            ConnectUdpService::try_new(scope.clone(), None)?
                .with_policy(DestinationScopePolicy::allow_private()),
        );
    let mut h3 = HttpServer::new_http3(scope.clone());
    h3.http3_mut().extended_connect = true;
    // Room for an inner QUIC packet in each native datagram.
    let mut transport = TransportConfig::default().with_initial_mtu(OUTER_INITIAL_MTU);
    h3.http3().configure_transport(&mut transport)?;
    let tls = TlsServerConfig::new()
        .with_server_auth(auth)
        .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
    let mut config = ServerConfig::try_from_rama_tls(&tls, TlsOptions::default())?;
    config.set_transport_config(Arc::new(transport));
    let endpoint = Endpoint::build(scope.clone())
        .with_server_config(config)
        .bind_address(SocketAddress::local_ipv4(0))
        .await?;
    let address = SocketAddress::from(endpoint.local_addr()?);
    tokio::spawn(endpoint.clone().serve(scope, h3.service(Arc::new(service))));
    Ok((address, endpoint))
}

#[tokio::test]
async fn explicit_h3_runs_through_a_masque_proxy_with_credentials() -> TestResult {
    let fixture = Fixture::new().await?;
    let origin = Server::start(fixture.auth.clone(), Version::HTTP_3).await?;
    let (proxy, proxy_endpoint) = masque_proxy(WeakScope::detached()).await?;
    let proxy_url = format!("h3+udp://{proxy}");
    let output = fixture
        .send(
            origin.url(),
            &[
                "--http3",
                "--proxy",
                &proxy_url,
                "--proxy-user",
                "john:secret",
                "--proxy-insecure",
            ],
        )
        .await?;
    succeeded(&output);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "hello from rama"
    );
    assert_eq!(origin.requests.lock().len(), 1);

    // Wrong credentials never reach the origin.
    let output = fixture
        .send(
            origin.url(),
            &[
                "--http3",
                "--proxy",
                &proxy_url,
                "--proxy-user",
                "john:wrong",
                "--proxy-insecure",
            ],
        )
        .await?;
    failed(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("407"), "{stderr}");
    assert_eq!(origin.requests.lock().len(), 1);
    proxy_endpoint.close(0u32, b"done");
    origin.close().await
}
