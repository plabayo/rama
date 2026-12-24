#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::allow_attributes,
    reason = "benchmark preconditions"
)]

//! Compare construction paths separately from per-request scripting.
//! The script is compiled once, outside measurement, as in rama serve.
//! Run with cargo bench -p rama --features serve,net,roto,tcp,tls --bench roto_stacks.

mod bench_alloc;

#[cfg(feature = "serve")]
use rama::{
    http::{BodyExtractExt as _, server::HttpServer},
    serve::service::{reverse_proxy::Upstream, roto::register_upstreams},
};
#[cfg(feature = "serve")]
use std::{sync::Arc, time::Duration};

use divan::{Bencher, black_box};
use rama::{
    Layer, Service,
    graceful::WeakScope,
    http::{
        Body, HeaderName, HeaderValue, Request, Response, StatusCode,
        roto::{Endpoint, HttpService},
        service::web::{Router, response::IntoResponse},
    },
    net::proxy::backend::BalancePolicy,
    roto::{Library, Object, Program},
    tcp::{proxy::TcpBalancer, roto::Pool},
};
use rama::{
    extensions::ExtensionsRef as _,
    http::layer::bandwidth::BandwidthLayer,
    layer::{LimitLayer, limit::policy::RateLimitReached},
    net::{
        rate::{Bandwidth, Quota},
        stream::{SocketInfo, layer::ThrottleMode},
    },
    utils::rate::Rate,
};
use std::{
    path::Path,
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn main() {
    divan::main();
}

fn echo_body() -> Object<HttpService> {
    HttpService::native(rama::service::service_fn(|req: Request| {
        std::future::ready(Ok::<_, std::convert::Infallible>(Response::new(
            req.into_body(),
        )))
    }))
}

fn program() -> Program {
    let mut lib = Library::default();
    rama::net::roto::register_snapshot(&mut lib, Default::default()).expect("net");
    rama::http::roto::register(&mut lib, Default::default(), |_, _| {}).expect("http");
    rama::tcp::roto::register(&mut lib, |_, _| {}).expect("tcp");
    lib.module("bench", "Benchmark helpers", |m| {
        m.function("echo()", "Return the request body.", echo_body)
    })
    .expect("register echo");
    lib.compile(Path::new(env!("CARGO_MANIFEST_DIR")).join("benches/roto_stacks.roto"))
        .expect("compile benchmark")
}

fn ready<F: Future>(future: F) -> F::Output {
    match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("unexpected I/O"),
    }
}

#[derive(Clone, Copy, Debug)]
enum Case {
    Router,
    Allowed,
    ManyHeaders,
    Http2,
    Http2Capture,
    Denied,
}

const CASES: &[Case] = &[
    Case::Router,
    Case::Allowed,
    Case::ManyHeaders,
    Case::Http2,
    Case::Http2Capture,
    Case::Denied,
];

fn measure(bencher: Bencher, case: Case, dispatch: impl Fn(Request) -> Response) {
    let make = || {
        let path = if matches!(case, Case::Denied) {
            "/internal"
        } else {
            "/health"
        };
        let mut req = Request::builder()
            .uri(path)
            .body(Body::empty())
            .expect("request");
        if matches!(case, Case::Http2 | Case::Http2Capture) {
            use rama::http::{
                Version,
                proto::h2::{PseudoHeaderOrder, frame::EarlyFrameStreamContext},
            };

            *req.version_mut() = Version::HTTP_2;
            req.extensions().insert(PseudoHeaderOrder::default());
            if matches!(case, Case::Http2Capture) {
                let mut recorder = EarlyFrameStreamContext::new_recorder();
                recorder.record_settings_frame(&Default::default());
                let capture = recorder.freeze_recorder().expect("HTTP/2 capture");
                req.extensions().insert(capture);
            }
        }
        if matches!(case, Case::ManyHeaders) {
            for _ in 0..32 {
                req.headers_mut()
                    .append("x-test", HeaderValue::from_static("value"));
            }
        }
        req
    };
    let res = dispatch(make());
    let expected = if matches!(case, Case::Denied) {
        403
    } else {
        204
    };
    assert_eq!(res.status().as_u16(), expected);
    let origin = res.headers().get("x-origin").map(|v| v.as_bytes());
    assert_eq!(
        origin,
        matches!(
            case,
            Case::Allowed | Case::ManyHeaders | Case::Http2 | Case::Http2Capture
        )
        .then_some("edge".as_bytes())
    );
    bencher
        .with_inputs(make)
        .bench_local_values(|req| dispatch(black_box(req)));
}

#[divan::bench(args = CASES)]
fn http_rust_inlined(bencher: Bencher, case: Case) {
    let router = Router::new().with_get("/health", StatusCode::NO_CONTENT);
    measure(bencher, case, |mut req| {
        if !matches!(case, Case::Router) {
            if req.uri().has_path_prefix("/internal") {
                return StatusCode::FORBIDDEN.into_response();
            }
            req.headers_mut()
                .insert("x-gateway", HeaderValue::from_static("rama"));
        }
        let mut res = ready(router.serve(req)).unwrap_or_else(IntoResponse::into_response);
        if !matches!(case, Case::Router) {
            res.headers_mut()
                .insert("x-origin", HeaderValue::from_static("edge"));
        }
        res
    });
}

// A second reference with the same resolved router and type erasure as
// the scripted layer. Rust can use static header names and values. The Roto
// bindings must validate dynamic names and values at the call boundary.
struct Policy;

struct Filtered(Endpoint);

impl Layer<Endpoint> for Policy {
    type Service = Filtered;

    fn layer(&self, inner: Endpoint) -> Filtered {
        Filtered(inner)
    }
}

impl Service<Request> for Filtered {
    type Output = Response;

    type Error = std::convert::Infallible;

    async fn serve(&self, mut req: Request) -> Result<Response, Self::Error> {
        if req.uri().has_path_prefix("/internal") {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        req.headers_mut()
            .insert("x-gateway", HeaderValue::from_static("rama"));
        let mut res = self.0.serve(req).await?;
        res.headers_mut()
            .insert("x-origin", HeaderValue::from_static("edge"));
        Ok(res)
    }
}

#[divan::bench(args = CASES)]
fn http_rust_layer(bencher: Bencher, case: Case) {
    let mut program = program();
    let router = program
        .call::<Object<HttpService>>("routes")
        .expect("factory")
        .resolve(&mut program)
        .expect("endpoint");
    let svc = if matches!(case, Case::Router) {
        router
    } else {
        Endpoint::new(Policy.into_layer(router))
    };
    measure(bencher, case, |req| {
        ready(svc.serve(req)).expect("infallible")
    })
}

#[divan::bench(args = CASES)]
fn http_roto(bencher: Bencher, case: Case) {
    let mut program = program();
    let name = if matches!(case, Case::Router) {
        "routes"
    } else {
        "filtered"
    };
    let svc = program
        .call::<Object<HttpService>>(name)
        .expect("factory")
        .resolve(&mut program)
        .expect("endpoint");
    measure(bencher, case, |req| {
        ready(svc.serve(req)).expect("infallible")
    })
}

#[derive(Clone, Copy, Debug)]
enum Source {
    Rust,
    Roto,
}

#[derive(Debug, Clone, Copy)]
enum Picker {
    RoundRobin,
    LeastConnections,
    ClientIpHash,
}

/// Measure assignment and release with a live flow. Compilation, parsing,
/// initial admission and all socket I/O stay outside the measured operation.
#[divan::bench(consts = [4, 64], args = [
    (Source::Rust, Picker::RoundRobin),
    (Source::Roto, Picker::RoundRobin),
    (Source::Rust, Picker::LeastConnections),
    (Source::Roto, Picker::LeastConnections),
    (Source::Rust, Picker::ClientIpHash),
    (Source::Roto, Picker::ClientIpHash),
])]
fn select_backend<const N: usize>(bencher: Bencher, case: (Source, Picker)) {
    let (source, policy) = case;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let targets: Vec<_> = (1..=N).map(|id| format!("127.0.0.{id}:8080")).collect();
    let scope = WeakScope::detached();
    let balancer = match source {
        Source::Rust => {
            let addresses = targets.iter().map(|addr| addr.parse().expect("address"));
            rt.block_on(TcpBalancer::fixed(addresses, None, scope))
                .expect("pool")
                .with_balance_policy(match policy {
                    Picker::RoundRobin => BalancePolicy::round_robin(),
                    Picker::LeastConnections => BalancePolicy::least_connections(),
                    Picker::ClientIpHash => BalancePolicy::client_ip_hash(),
                })
        }
        Source::Roto => {
            let factory = match policy {
                Picker::RoundRobin => "rotating",
                Picker::LeastConnections => "least",
                Picker::ClientIpHash => "affinity",
            };
            let pool = program()
                .function::<Vec<String>, Object<Pool>>(factory)
                .expect("factory")(targets);
            rt.block_on(pool.build(scope)).expect("pool")
        }
    }
    .with_affinity_key([42; 16]);
    let client = std::net::IpAddr::from([192, 0, 2, 1]);
    let active = balancer.assign(Some(client)).expect("first assignment");
    for i in 1..=N {
        let next = balancer.assign(Some(client)).expect("next assignment");
        let same = match policy {
            Picker::RoundRobin => i == N,
            Picker::LeastConnections => false,
            Picker::ClientIpHash => true,
        };
        assert_eq!(next.id == active.id, same);
    }
    bencher.bench_local(|| {
        let flow = balancer
            .assign(Some(black_box(client)))
            .expect("assignment");
        black_box(flow.id)
    });
}

/// Both factories yield the same TcpBalancer. Check equivalence over two
/// fresh TCP connections per sample. Socket costs dominate this measurement.
#[divan::bench(args = [Source::Rust, Source::Roto], sample_size = 1)]
fn tcp_loopback(bencher: Bencher, source: Source) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let bind = || {
        rt.block_on(TcpListener::bind("127.0.0.1:0"))
            .expect("listen")
    };
    let front = bind();
    let upstream = bind();
    let addr = upstream.local_addr().expect("backend");
    let listen = front.local_addr().expect("frontend");
    let scope = WeakScope::detached();
    let svc = match source {
        Source::Rust => rt.block_on(TcpBalancer::fixed(vec![addr.into()], None, scope)),
        Source::Roto => {
            let pool = program()
                .function::<String, Object<Pool>>("forward")
                .expect("factory")(addr.to_string());
            rt.block_on(pool.build(scope))
        }
    }
    .expect("balance");
    let exchange = || {
        rt.block_on(async {
            let client = async {
                let mut s = TcpStream::connect(listen).await.expect("connect");
                s.write_all(b"ping").await.expect("write");
                let mut buf = [0; 4];
                s.read_exact(&mut buf).await.expect("reply");
                assert_eq!(buf, *b"ping");
            };
            let backend = async {
                let (mut s, _) = upstream.accept().await.expect("backend accept");
                let mut buf = [0; 4];
                s.read_exact(&mut buf).await.expect("read");
                s.write_all(&buf).await.expect("echo");
            };
            let forward = async {
                let (s, _) = front.accept().await.expect("frontend accept");
                svc.serve(rama::tcp::TcpStream::from(s))
                    .await
                    .expect("forward");
            };
            tokio::join!(client, backend, forward);
        })
    };
    exchange();
    bencher.bench_local(exchange);
}

/// Hold one TCP connection open to isolate the per-request cost on HTTP/1.1.
/// Compare dynamic edits and prepared headers over the same connection.
#[divan::bench(args = [Step::Rust, Step::Full, Step::RustPrepared, Step::Prepared], sample_size = 8)]
fn http_loopback(bencher: Bencher, step: Step) {
    use rama::http::server::HttpServer;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let service = step.service();
    let mut client = rt.block_on(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let addr = listener.local_addr().expect("address");
        let (client, peer) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (peer, _) = peer.expect("accept");
        let server = HttpServer::auto(WeakScope::detached()).service(service);
        tokio::spawn(async move {
            let _result = server.serve(rama::tcp::TcpStream::from(peer)).await;
        });
        client.expect("connect")
    });
    let mut exchange = || {
        rt.block_on(async {
            client
                .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .expect("request");
            let mut buf = [0; 512];
            let mut n = 0;
            while !buf[..n].ends_with(b"\r\n\r\n") {
                let read = client.read(&mut buf[n..]).await.expect("response");
                assert_ne!(read, 0);
                n += read;
            }
            assert!(buf[..n].starts_with(b"HTTP/1.1 204"));
            assert!(
                buf[..n]
                    .windows(14)
                    .any(|s| s.eq_ignore_ascii_case(b"x-origin: edge"))
            );
        });
    };
    // Warm the connection and executor for each case before Divan samples it.
    let warmup = std::time::Instant::now();
    while warmup.elapsed() < std::time::Duration::from_millis(250) {
        exchange();
    }
    bencher.bench_local(exchange);
}

// Unlike Policy's static values, parse and validate both fields each time.
// Keep the input opaque so the compiler cannot fold validation of the literals.
struct DynamicPolicy(Endpoint);

impl Service<Request> for DynamicPolicy {
    type Output = Response;

    type Error = std::convert::Infallible;

    async fn serve(&self, mut req: Request) -> Result<Response, Self::Error> {
        if req.uri().has_path_prefix(black_box("/internal")) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }

        req.headers_mut().insert(
            HeaderName::from_bytes(black_box(b"x-gateway")).expect("header"),
            HeaderValue::from_bytes(black_box(b"rama")).expect("value"),
        );

        let mut res = self.0.serve(req).await?;
        res.headers_mut().insert(
            HeaderName::from_bytes(black_box(b"x-origin")).expect("header"),
            HeaderValue::from_bytes(black_box(b"edge")).expect("value"),
        );

        Ok(res)
    }
}

// Build the same headers from runtime input once, outside measurement.
struct PreparedPolicy {
    router: Endpoint,
    gateway: HeaderName,
    origin: HeaderName,
    rama: HeaderValue,
    edge: HeaderValue,
}

impl Service<Request> for PreparedPolicy {
    type Output = Response;

    type Error = std::convert::Infallible;

    async fn serve(&self, mut req: Request) -> Result<Response, Self::Error> {
        if req.uri().has_path_prefix("/internal") {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        req.headers_mut()
            .insert(self.gateway.clone(), self.rama.clone());
        let mut res = self.router.serve(req).await?;
        res.headers_mut()
            .insert(self.origin.clone(), self.edge.clone());
        Ok(res)
    }
}

/// Compare a single change at a time on the same resolved service. The
/// compiler and service construction stay outside the measured operation.
#[derive(Clone, Copy, Debug)]
enum Step {
    Native,
    Rust,
    Wrapped,
    Identity,
    Path,
    RequestHeader,
    ResponseHeader,
    BothHeaders,
    // Full evaluates five Roto string literals. Constants hoists the strings,
    // but still parses both headers. Prepared also hoists header validation.
    Full,
    RustDynamic,
    Constants,
    Prepared,
    RustPrepared,
}

impl Step {
    fn service(self) -> Endpoint {
        let mut program = program();
        let router = program
            .call::<Object<HttpService>>("routes")
            .expect("factory")
            .resolve(&mut program)
            .expect("endpoint");

        self.wrap(router, &mut program)
    }

    fn wrap(self, router: Endpoint, program: &mut Program) -> Endpoint {
        use rama::http::roto::middleware_named;

        match self {
            Self::Native => router,
            Self::Rust => Endpoint::new(Policy.into_layer(router)),
            Self::Wrapped => Endpoint::new(router),
            Self::RustDynamic => Endpoint::new(DynamicPolicy(router)),
            Self::RustPrepared => Endpoint::new(PreparedPolicy {
                router,
                gateway: HeaderName::from_bytes(b"x-gateway").expect("header"),
                origin: HeaderName::from_bytes(b"x-origin").expect("header"),
                rama: HeaderValue::from_bytes(b"rama").expect("value"),
                edge: HeaderValue::from_bytes(b"edge").expect("value"),
            }),
            _ => {
                let request = match self {
                    Self::Path => "inspect_path",
                    Self::RequestHeader | Self::BothHeaders => "edit_request",
                    Self::Full => "handle_request",
                    Self::Constants => "prepared_request",
                    Self::Prepared => "typed_request",
                    _ => "pass",
                };
                let response = match self {
                    Self::ResponseHeader | Self::BothHeaders | Self::Full => "handle_response",
                    Self::Constants => "prepared_response",
                    Self::Prepared => "typed_response",
                    _ => "unchanged",
                };
                let layer = middleware_named(program, request, response).expect("hook pair");
                Endpoint::new(layer.into_layer(router))
            }
        }
    }
}

#[divan::bench(args = [
    Step::Native, Step::Rust, Step::Wrapped, Step::Identity, Step::Path, Step::RequestHeader,
    Step::ResponseHeader, Step::BothHeaders, Step::Full, Step::RustDynamic, Step::Constants, Step::Prepared, Step::RustPrepared,
])]
fn hook_cost(bencher: Bencher, step: Step) {
    let svc = step.service();
    let make = || {
        Request::builder()
            .uri("/health")
            .body(Body::empty())
            .expect("request")
    };
    let dispatch = |req| ready(svc.serve(req)).expect("infallible");
    let response = dispatch(make());
    assert_eq!(response.status(), 204);
    assert_eq!(
        response.headers().contains_key("x-origin"),
        matches!(
            step,
            Step::Rust
                | Step::ResponseHeader
                | Step::BothHeaders
                | Step::Full
                | Step::RustDynamic
                | Step::Constants
                | Step::Prepared
                | Step::RustPrepared
        )
    );
    bencher
        .with_inputs(make)
        .bench_local_values(|req| dispatch(black_box(req)));
}

/// Compare a complete script endpoint with the same native hash and response.
#[divan::bench(args = [Source::Rust, Source::Roto])]
fn fingerprint(bencher: Bencher, source: Source) {
    use rama::http::fingerprint::Ja4H;
    let handler =
        rama::http::roto::endpoint_named(&mut program(), "fingerprint").expect("endpoint");
    let make = || {
        Request::builder()
            .uri("/orders")
            .header("host", "example.org")
            .header("accept-language", "en")
            .header("accept", "text/html")
            .body(Body::empty())
            .expect("metadata")
    };
    let dispatch = |req: Request| match source {
        Source::Rust => Ja4H::compute(&req)
            .expect("HTTP fingerprint")
            .to_string()
            .into_response(),
        Source::Roto => ready(handler.serve(req)).expect("infallible"),
    };
    assert_eq!(dispatch(make()).status(), 200);
    bencher
        .with_inputs(make)
        .bench_local_values(|req| dispatch(black_box(req)));
}

/// A real pooled origin on loopback. Drive the proxy directly so the measured
/// cost includes the outbound HTTP exchange and consumption of its response.
#[cfg(feature = "serve")]
#[divan::bench(args = [Source::Rust, Source::Roto], sample_size = 8)]
fn reverse_proxy(bencher: Bencher, source: Source) {
    bench_proxy(bencher, source, Step::Native);
}

/// Exercise both hooks with populated request and response headers. Every
/// case uses the same pooled origin and checks both edits on the wire.
#[cfg(feature = "serve")]
#[divan::bench(args = [Step::RustPrepared, Step::Prepared, Step::RustDynamic, Step::Full], sample_size = 8)]
fn reverse_proxy_hooks(bencher: Bencher, step: Step) {
    let source = match step {
        Step::RustPrepared | Step::RustDynamic => Source::Rust,
        _ => Source::Roto,
    };

    bench_proxy(bencher, source, step);
}

#[cfg(feature = "serve")]
fn bench_proxy(bencher: Bencher, source: Source, step: Step) {
    let hooks = !matches!(step, Step::Native);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let svc = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let addr = listener.local_addr().expect("address");
        let scope = WeakScope::detached();
        tokio::spawn(async move {
            let server = HttpServer::auto(WeakScope::detached()).service(
                rama::service::service_fn(move |req: Request| async move {
                    assert_eq!(req.headers()["host"], "shop.invalid");
                    if hooks {
                        assert_eq!(req.headers()["x-gateway"], "rama");
                    }

                    Ok::<_, std::convert::Infallible>("orders".into_response())
                }),
            );
            while let Ok((peer, _)) = listener.accept().await {
                let server = server.clone();
                tokio::spawn(async move {
                    let _result = server.serve(rama::tcp::TcpStream::from(peer)).await;
                });
            }
        });
        match source {
            Source::Rust => {
                let backends = TcpBalancer::fixed(vec![addr.into()], None, scope.clone())
                    .await
                    .expect("pool");
                let mut config = Upstream::default();
                config.preserve_host = true;
                config.max_in_flight = Some(128);
                config.header_timeout = Duration::from_secs(10);
                config.idle_timeout = Some(Duration::from_secs(5));
                Endpoint::new(config.build(Arc::new(backends), scope).expect("proxy"))
            }
            Source::Roto => {
                let mut lib = Library::default();
                rama::net::roto::register_snapshot(&mut lib, Default::default()).expect("net");
                rama::http::roto::register(&mut lib, Default::default(), |_, _| {}).expect("http");
                rama::tcp::roto::register(&mut lib, |_, _| {}).expect("tcp");
                register_upstreams(&mut lib, Path::new(""), scope).expect("upstreams");
                let mut program = lib
                    .compile(Path::new(env!("CARGO_MANIFEST_DIR")).join("benches/roto_proxy.roto"))
                    .expect("program");
                let svc = program
                    .function::<String, Object<HttpService>>("proxy")
                    .expect("factory")(addr.to_string())
                .resolve(&mut program)
                .expect("proxy");
                program.take_startup().prepare().await.expect("admission");
                svc
            }
        }
    });
    let svc = if hooks {
        step.wrap(svc, &mut program())
    } else {
        svc
    };

    let exchange = || {
        rt.block_on(async {
            let req = Request::builder()
                .uri("/orders")
                .header("host", "shop.invalid")
                .body(Body::empty())
                .expect("request");
            let res = svc.serve(req).await.expect("service");
            assert_eq!(res.status(), 200);
            if hooks {
                assert_eq!(res.headers()["x-origin"], "edge");
            }
            assert_eq!(res.try_into_string().await.expect("body"), "orders");
        })
    };
    let warmup = std::time::Instant::now();
    while warmup.elapsed() < Duration::from_millis(250) {
        exchange();
    }
    bencher.bench_local(exchange);
}

#[divan::bench(args = [Source::Rust, Source::Roto])]
fn client_quota(bencher: Bencher, source: Source) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");
    let _guard = rt.enter();
    let mut program = program();
    let factory = if matches!(source, Source::Rust) {
        "routes"
    } else {
        "limited"
    };
    let mut endpoint = program
        .call::<Object<HttpService>>(factory)
        .expect("factory")
        .resolve(&mut program)
        .expect("service");
    if matches!(source, Source::Rust) {
        let policy = Quota::new(Rate::per_sec(1_000_000_000)).per_client();
        let limit =
            LimitLayer::new(policy).with_error_into_response_fn(|error: rama::error::BoxError| {
                Ok::<_, std::convert::Infallible>(match error.downcast_ref::<RateLimitReached>() {
                    Some(limit) => RateLimitReached::new(limit.retry_after).into_response(),
                    None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                })
            });
        endpoint = Endpoint::new(limit.into_layer(endpoint));
    }
    let peer = "192.0.2.1:8000".parse().expect("peer");
    let make = || {
        let req = Request::builder()
            .uri("/health")
            .body(Body::empty())
            .expect("request");
        req.extensions().insert(SocketInfo::new(None, peer));
        req
    };
    let call = |req| ready(endpoint.serve(req)).expect("response");
    assert_eq!(call(make()).status(), 204);
    bencher
        .with_inputs(make)
        .bench_local_values(|req| call(black_box(req)));
}

#[divan::bench(args = [Source::Rust, Source::Roto])]
fn body_pacing(bencher: Bencher, source: Source) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");
    let _guard = rt.enter();
    let mut program = program();
    let endpoint = match source {
        Source::Rust => {
            let budget = Bandwidth::new(ThrottleMode::per_conn(Rate::per_sec(1_000_000_000)));
            let inner = echo_body().resolve(&mut program).expect("echo");
            Endpoint::new(BandwidthLayer::Upload(budget).into_layer(inner))
        }
        Source::Roto => program
            .call::<Object<HttpService>>("shaped")
            .expect("factory")
            .resolve(&mut program)
            .expect("service"),
    };
    let run = |req| {
        use rama::http::body::util::BodyExt as _;
        let mut res = ready(endpoint.serve(req)).expect("response");
        ready(res.body_mut().frame())
            .expect("frame")
            .expect("data")
            .into_data()
            .expect("bytes")
    };
    let make = || Request::new(Body::from("upload"));
    assert_eq!(run(make()), "upload");
    bencher
        .with_inputs(make)
        .bench_local_values(|req| run(black_box(req)));
}
