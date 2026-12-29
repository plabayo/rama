use super::*;

// Every published program must have a real listener and a behavior check.
// Adding a new one to the catalog without a corresponding case fails CI.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn published_examples() {
    let index = docs("examples");
    let mut tested = std::collections::BTreeSet::new();

    for line in index.lines().filter(|line| line.starts_with("examples.")) {
        let topic = line.split_whitespace().next().unwrap();
        let name = topic.strip_prefix("examples.").unwrap();
        assert!(tested.insert(name));
        let source = fs::read_to_string(fixtures().join(format!("{name}.roto"))).unwrap();
        assert_eq!(docs(topic), source);

        match name {
            "add_header" => {
                let response = Server::start(name, &[]).get("/");
                assert!(response.starts_with("HTTP/1.1 204"));
                assert_eq!(
                    response
                        .lines()
                        .filter(|line| line.eq_ignore_ascii_case("cache-control: no-store"))
                        .count(),
                    1
                );
            }
            "sanitize_headers" => {
                let mut server = Server::start(name, &[]);
                for headers in [
                    "X-Debug: on\r\nx-debug: verbose\r\n",
                    "X-Internal-User: root\r\nx-internal-user: admin\r\nX-Debug: yes\r\n",
                ] {
                    let response = server.get_with_headers("/", headers);
                    assert!(response.ends_with("anonymous"), "{response}");
                }
            }
            "greeting" => {
                let mut server = Server::start(name, &[]);
                assert!(server.get("/").ends_with("Hello, world!"));
                assert!(server.get("/?name=Ada").ends_with("Hello, Ada!"));
            }
            "layers" => {
                let mut server = Server::start(name, &[]);
                let public = server.get("/").to_ascii_lowercase();
                assert!(public.starts_with("http/1.1 204"), "{public}");
                assert!(public.contains("x-route: public"));
                assert!(public.contains("cache-control: no-store"));
                let private = server.get("/private").to_ascii_lowercase();
                assert!(private.starts_with("http/1.1 403"), "{private}");
                assert!(!private.contains("x-route:"));
                assert!(private.contains("cache-control: no-store"));
            }
            "header_layers" => {
                let reply = Server::start(name, &[]).get("/").to_ascii_lowercase();
                assert!(reply.starts_with("http/1.1 204"), "{reply}");
                for header in ["cache-control: no-store", "server:", "date:"] {
                    assert!(reply.contains(header), "{reply}");
                }
            }
            "request_id" => {
                let mut server = Server::start(name, &[]);
                let mut fetch = |path, headers| {
                    let reply = server.get_with_headers(path, headers);
                    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
                    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
                    let ids: Vec<_> = head
                        .lines()
                        .filter_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            key.eq_ignore_ascii_case("x-request-id")
                                .then(|| value.trim())
                        })
                        .collect();
                    assert_eq!(ids, [body]);
                    body.to_owned()
                };
                let first = fetch("/id/", "");
                assert_eq!(first.len(), 36);
                assert_ne!(fetch("/id", ""), first);
                assert_eq!(fetch("/id///?q=/", "X-Request-Id: given\r\n"), "given");
                let missing = server.get("/other").to_ascii_lowercase();
                assert!(missing.starts_with("http/1.1 404"));
                assert!(missing.contains("x-request-id:"));
            }
            "gateway" => reverse_proxy(),
            "sni" => encrypted_sni_passthrough(),
            "operations" => operations(),
            "quotas" => quotas(),
            "balance" => round_robin(),
            "ingress" => ingress(),
            "portal" => protected_downloads(),
            "files" => files(),
            "hooks" => hooks(),
            "firewall" => firewall_tracks_atomic_replacement(),
            "php" => php_alone_and_in_router().await,
            "utilities" => two_services_in_one_program(),
            _ => panic!("missing end-to-end check for {name}"),
        }
    }

    assert_eq!(
        tested,
        [
            "add_header",
            "sanitize_headers",
            "greeting",
            "balance",
            "gateway",
            "sni",
            "operations",
            "quotas",
            "files",
            "firewall",
            "hooks",
            "header_layers",
            "request_id",
            "ingress",
            "layers",
            "php",
            "portal",
            "utilities"
        ]
        .into()
    );
    assert!(docs("http.compression").starts_with("http.compression() -> HttpLayer"));
}

#[tokio::test]
async fn published_examples_middleware() {
    use rama::{
        Layer, Service,
        http::{Body, Request, Response, roto},
        roto::Library,
        service::service_fn,
    };

    for name in ["add_header", "sanitize_headers", "hooks"] {
        let source = docs(&format!("examples.{name}.middleware"));
        assert!(!source.contains("fn main("));
        assert!(!source.contains("fn endpoint("));
        let mut library = Library::default();
        roto::register_handlers(&mut library).unwrap();
        let dir = rama::utils::fs::tempdir().unwrap();
        let path = dir.path().join(format!("{name}.middleware.roto"));
        fs::write(&path, source).unwrap();
        let mut program = library.compile(path).unwrap();
        let layer = roto::RotoLayer::from_program(&mut program).unwrap();
        let service = layer.into_layer(service_fn(move |req: Request| async move {
            if name != "add_header" {
                assert!(!req.headers().contains_key("x-debug"));
            }
            if name == "sanitize_headers" {
                assert!(!req.headers().contains_key("x-internal-user"));
            } else if name == "hooks" {
                assert_eq!(req.headers()["x-gateway"], "rama");
            }
            Ok::<_, std::convert::Infallible>(Response::new(Body::empty()))
        }));
        let req = Request::builder()
            .header("x-debug", "true")
            .header("x-internal-user", "admin")
            .body(Body::empty())
            .unwrap();
        let res = service.serve(req).await.unwrap();
        assert_eq!(res.status(), 200);
        if name == "add_header" {
            assert_eq!(res.headers()["cache-control"], "no-store");
        } else if name == "hooks" {
            assert_eq!(res.headers()["x-powered-by"], "rama");
        }
    }
}

fn hooks() {
    let mut server = Server::start("hooks", &[]);
    let reply = server.get("/?name=Ada");
    assert!(reply.contains("Hello Ada!"), "{reply}");
    assert!(reply.to_ascii_lowercase().contains("x-powered-by: rama"));
    assert!(server.get("/private").starts_with("HTTP/1.1 403"));
}

fn files() {
    let mut server = Server::start("files", &[]);
    assert!(server.get("/test.txt").contains("served by Rama"));

    let file = server.dir.path().join("public/large.txt");
    fs::write(file, "served by Rama\n".repeat(1024)).unwrap();
    let reply = server.get_bytes("/large.txt", "Accept-Encoding: gzip\r\n");
    let end = reply.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let headers = std::str::from_utf8(&reply[..end])
        .unwrap()
        .to_ascii_lowercase();
    assert!(headers.contains("content-encoding: gzip"), "{headers}");
    assert!(reply[end + 4..].windows(3).any(|w| w == b"\x1f\x8b\x08"));
}

fn firewall_tracks_atomic_replacement() {
    let mut server = Server::start("firewall", &[]);
    assert!(server.get("/").starts_with("HTTP/1.1 204"));
    for (policy, status) in [("127.0.0.1", 403), ("192.0.2.0/24", 204)] {
        let temp = server.dir.path().join("next");
        fs::write(&temp, policy).unwrap();
        fs::rename(&temp, server.dir.path().join("blocked.cidr")).unwrap();
        let start = Instant::now();
        while !server.get("/").starts_with(&format!("HTTP/1.1 {status}")) {
            assert!(start.elapsed() < WAIT);
            thread::sleep(Duration::from_millis(40))
        }
    }
}

fn protected_downloads() {
    let mut server = Server::start("portal", &[]);
    let dir = server.dir.path().join("public/downloads");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("report.txt"), "office report").unwrap();

    assert!(server.get("/health").starts_with("HTTP/1.1 204"));
    let path = "/downloads/report.txt";
    assert!(server.get(path).starts_with("HTTP/1.1 403"));
    let outside = server.get_with_headers(path, "X-Forwarded-For: 198.51.100.5\r\n");
    assert!(outside.starts_with("HTTP/1.1 403"));
    let allowed = server.get_with_headers(path, "X-Forwarded-For: 192.0.2.5\r\n");
    assert!(allowed.contains("office report"), "{allowed}");
    for (method, client, status) in [
        ("POST", "192.0.2.5", 405),
        ("DELETE", "192.0.2.5", 405),
        ("DELETE", "198.51.100.5", 403),
        ("HEAD", "192.0.2.5", 200),
    ] {
        let mut conn = server.connect(server.addr);
        write!(conn, "{method} {path} HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: {client}\r\nConnection: close\r\n\r\n").unwrap();
        let mut response = String::new();
        conn.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{response}"
        );
        if status == 405 {
            assert!(response.to_ascii_lowercase().contains("allow: get,head"));
        }
        assert!(!response.contains("office report"));
    }
    assert_eq!(
        fs::read_to_string(dir.join("report.txt")).unwrap(),
        "office report"
    );
    assert!(server.get("/other").starts_with("HTTP/1.1 404"));
}

// The initial readiness probe is a TCP connection without a payload.
fn accept_application(listeners: &[TcpListener]) -> (usize, TcpStream, u8) {
    let start = Instant::now();

    loop {
        for (index, listener) in listeners.iter().enumerate() {
            if let Ok((mut stream, _)) = listener.accept() {
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();

                let mut first = [0];
                if stream.read(&mut first).unwrap() > 0 {
                    return (index, stream, first[0]);
                }
            }
        }

        assert!(start.elapsed() < WAIT, "no application connection");
        thread::sleep(Duration::from_millis(10));
    }
}

fn round_robin() {
    let backends = [local(), local()];
    for listener in &backends {
        listener.set_nonblocking(true).unwrap();
    }

    let mut server = Server::start(
        "balance",
        &[
            ("127.0.0.1:9001", backends[0].local_addr().unwrap()),
            ("127.0.0.1:9002", backends[1].local_addr().unwrap()),
        ],
    );

    for expected in [0, 1, 0] {
        let mut client = server.connect(server.addr);
        client.write_all(b"R").unwrap();
        let (index, mut peer, first) = accept_application(&backends);
        assert_eq!((index, first), (expected, b'R'));
        peer.write_all(b"OK").unwrap();
        let mut reply = [0; 2];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"OK");
    }
}

fn ingress() {
    let web = [local(), local()];
    let tls = [local(), local()];
    for listener in web.iter().chain(&tls) {
        listener.set_nonblocking(true).unwrap();
    }

    let mut server = Server::start(
        "ingress",
        &[
            ("0.0.0.0:80", "127.0.0.1:0".parse().unwrap()),
            ("0.0.0.0:443", "[::1]:0".parse().unwrap()),
            ("10.0.1.11:8080", web[0].local_addr().unwrap()),
            ("10.0.1.12:8080", web[1].local_addr().unwrap()),
            ("10.0.1.11:8443", tls[0].local_addr().unwrap()),
            ("10.0.1.12:8443", tls[1].local_addr().unwrap()),
        ],
    );

    let http = server.addr;
    let https = server.endpoint(true, &[]);

    let mut open = |addr, listeners: &[TcpListener]| {
        let mut client = server.connect(addr);
        client.write_all(b"ping").unwrap();
        let (index, mut peer, first) = accept_application(listeners);

        let mut header = [first; 16];
        peer.read_exact(&mut header[1..]).unwrap();
        assert_eq!(&header[..13], b"\r\n\r\n\0\r\nQUIT\n\x21");
        let length = usize::from(u16::from_be_bytes([header[14], header[15]]));
        assert_eq!(length, if addr.is_ipv4() { 12 } else { 36 });
        let mut addresses = vec![0; length];
        peer.read_exact(&mut addresses).unwrap();
        let source = client.local_addr().unwrap().port();
        assert_eq!(&addresses[length - 4..length - 2], &source.to_be_bytes());
        assert_eq!(&addresses[length - 2..], &addr.port().to_be_bytes());

        let mut payload = [0; 4];
        peer.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"ping");
        (index, client, peer)
    };

    let first = open(http, &web);
    let next = open(http, &web);
    assert_ne!(first.0, next.0, "avoid the occupied backend");

    let first = open(https, &tls);
    let next = open(https, &tls);
    assert_eq!(first.0, next.0, "keep a client on one backend");
}

async fn php_alone_and_in_router() {
    use rama::{
        gateway::fastcgi::{FastCgiRequest, FastCgiResponse, FastCgiServer},
        service::service_fn,
    };
    let listener = super::local();
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let target = listener.local_addr().unwrap();

    let backend = tokio::spawn(async move {
        for _ in 0..2 {
            let (io, _) = listener.accept().await.unwrap();
            let server = FastCgiServer::new(service_fn(async |req: FastCgiRequest| {
                assert_eq!(
                    req.param(b"SCRIPT_FILENAME"),
                    Some(b"/srv/www/index.php".as_slice())
                );
                assert_eq!(req.param(b"QUERY_STRING"), Some(b"test=42".as_slice()));
                req.stdin.collect().await?;
                Ok::<_, std::io::Error>(FastCgiResponse::new(
                    "Content-Type: text/plain\r\n\r\nPHP response".to_owned(),
                ))
            }));
            server.serve_connection(io).await.unwrap();
        }
    });
    let mut server = Server::start("php", &[("127.0.0.1:9000", target)]);
    let mut upload = server.connect(server.addr);
    upload.write_all(b"POST /test.php HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048577\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").unwrap();
    let mut status = [0; 12];
    upload.read_exact(&mut status).unwrap();
    assert_eq!(&status, b"HTTP/1.1 413");
    let direct = server.get("/test.php?test=42");
    assert!(direct.contains("PHP response"), "{direct}");
    server.addr = server.endpoint(true, &[]);
    assert!(server.get("/health").starts_with("HTTP/1.1 204"));
    let routed = server.get("/app/test.php?test=42");
    assert!(routed.contains("PHP response"), "{routed}");
    tokio::time::timeout(WAIT, backend).await.unwrap().unwrap();
    assert!(server.get("/app/test.php").starts_with("HTTP/1.1 502"));
}

fn two_services_in_one_program() {
    let mut server = Server::start("utilities", &[]);
    let v6 = server.endpoint(true, &[]);
    for addr in [server.addr, v6] {
        let mut client = server.connect(addr);
        client.write_all(b"rama").unwrap();
        let mut reply = [0; 4];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"rama");
    }
}

fn reverse_proxy() {
    fn backend(healthy: bool) -> (SocketAddr, thread::JoinHandle<()>) {
        let listener = local();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let start = Instant::now();
            let mut checked = false;
            loop {
                assert!(start.elapsed() < WAIT);
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    req.push(byte[0]);
                }
                let req = String::from_utf8(req).unwrap().to_ascii_lowercase();
                if req.starts_with("get /ready ") {
                    checked = true;
                    if healthy {
                        stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .unwrap();
                        continue;
                    }
                    stream.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                    break;
                }
                assert!(healthy && checked);
                if req.starts_with("get /orders/busy ") {
                    stream
                        .write_all(
                            b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                    continue;
                }
                assert!(req.starts_with("get /orders/7?full=yes http/1.1"), "{req}");
                assert!(req.contains(&format!("host: {addr}")), "{req}");
                assert!(!req.contains("x-forwarded-for"));
                stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close, x-private\r\nX-Private: internal\r\nContent-Length: 5\r\n\r\norder").unwrap();
                break;
            }
        });
        (addr, handle)
    }

    let (a, unavailable) = backend(false);
    let (b, available) = backend(true);
    let mut server = Server::start("gateway", &[("127.0.0.1:9001", a), ("127.0.0.1:9002", b)]);
    assert!(server.get("/health").starts_with("HTTP/1.1 204"));
    // A route-specific error must not take all other routes offline.
    assert!(server.get("/orders/busy").starts_with("HTTP/1.1 503"));
    let reply = server.get_with_headers("/orders/7?full=yes", "X-Forwarded-For: 192.0.2.3\r\n");
    assert!(reply.ends_with("order"), "{reply}");
    assert!(!reply.to_ascii_lowercase().contains("x-private"));
    unavailable.join().unwrap();
    available.join().unwrap();
    // The origin can reset a queued connection before the next dial gets
    // refused. Only a refusal (or a failed probe) quarantines the backend.
    let deadline = Instant::now() + WAIT;
    loop {
        let reply = server.get("/orders");
        if reply.starts_with("HTTP/1.1 503") {
            break;
        }

        assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
        assert!(Instant::now() < deadline, "backend stayed eligible");
        thread::sleep(Duration::from_millis(10));
    }
}

fn quotas() {
    let mut server = Server::start("quotas", &[]);
    for (client, expected) in [
        ("192.0.2.1", 200),
        ("192.0.2.1", 200),
        ("192.0.2.1", 429),
        ("192.0.2.2", 200),
        ("2001:db8::1", 200),
        ("2001:db8::2", 200),
        ("2001:db8::3", 429),
    ] {
        let reply = server.get_with_headers("/download", &format!("X-Forwarded-For: {client}\r\n"));
        assert!(
            reply.starts_with(&format!("HTTP/1.1 {expected}")),
            "{reply}"
        );
        if expected == 429 {
            assert!(reply.to_ascii_lowercase().contains("retry-after:"));
        }
    }
    assert!(server.get("/health").starts_with("HTTP/1.1 204"));
}

fn operations() {
    let mut server = Server::start("operations", &[]);
    let file = server.get("/release");
    assert!(file.contains("served by Rama"));
    assert!(
        file.to_lowercase().contains("content-type: text/plain"),
        "{file}"
    );
    assert!(server.get("/test.txt").starts_with("HTTP/1.1 410"));
    let reply = server.get("/ip");
    assert!(reply.contains("127.0.0.1"), "{reply}");
    assert!(server.get("/ip").starts_with("HTTP/1.1 429"));
    assert!(server.get("/release").starts_with("HTTP/1.1 200"));
    for (host, status) in [("localhost", "202"), ("other.example", "403")] {
        let mut client = server.connect(server.addr);
        write!(client, "POST /refresh HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with(&format!("HTTP/1.1 {status}")), "{reply}");
    }
}

fn encrypted_sni_passthrough() {
    use rama::tls::boring::core::{
        pkey::PKey,
        ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode},
        x509::X509,
    };

    let api = local();
    let web = local();
    let mut server = Server::start(
        "sni",
        &[
            ("127.0.0.1:9443", api.local_addr().unwrap()),
            ("127.0.0.1:9444", web.local_addr().unwrap()),
        ],
    );
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    let key = PKey::private_key_from_pem(include_bytes!("../cli/utils/example_tls.key")).unwrap();
    let cert = X509::from_pem(include_bytes!("../cli/utils/example_tls.crt")).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert).unwrap();
    let acceptor = acceptor.build();
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    let connector = connector.build();

    thread::scope(|scope| {
        for (listener, label) in [(&api, b'a'), (&web, b'w')] {
            let acceptor = &acceptor;
            scope.spawn(move || {
                listener.set_nonblocking(true).unwrap();
                let start = Instant::now();
                let stream = loop {
                    if let Ok((stream, _)) = listener.accept() {
                        break stream;
                    }
                    assert!(start.elapsed() < WAIT);
                    thread::sleep(Duration::from_millis(5));
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                let mut tls = acceptor.accept(stream).unwrap();
                tls.write_all(&[label]).unwrap();
            });
        }
        for (name, label) in [("api.example", b'a'), ("www.example", b'w')] {
            let mut tls = connector
                .connect(Some(name), server.connect(server.addr))
                .unwrap();
            let mut body = [0];
            tls.read_exact(&mut body).unwrap();
            assert_eq!(body, [label]);
        }
    });
}
