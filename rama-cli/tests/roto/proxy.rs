use super::*;

#[test]
fn forwarded_authority_capacity_and_metrics() {
    let backend = local();
    let mut gateway = Server::program(
        &format!(
            r#"
fn main() {{
    let origin = tcp.pool(["{}"])
        .http()
        .preserve_host()
        .forward_client()
        .max_in_flight(1)
        .connect_timeout(time.seconds(2))
        .header_timeout(time.seconds(4))
        .idle_timeout(time.seconds(1));

    let app = http.router()
        .get("/metrics", origin.metrics())
        .path_prefix("/api", origin.reverse_proxy())
        .get("/scrape", origin.prometheus());

    http.listen("127.0.0.1:0").serve(app);
}}
"#,
            backend.local_addr().unwrap()
        ),
        &[],
    );
    let mut client = gateway.connect(gateway.addr);
    client.write_all(b"GET /api HTTP/1.1\r\nHost: shop.invalid:8123\r\nForwarded: for=192.0.2.3\r\nX-Forwarded-For: 192.0.2.3\r\nCF-Connecting-IP: 192.0.2.3\r\nConnection: close\r\n\r\n").unwrap();
    let mut stream = accept_until(&backend);
    let req = read_head(&mut stream).to_lowercase();
    assert!(req.contains("host: shop.invalid:8123"), "{req}");
    assert!(!req.contains("192.0.2.3"), "{req}");
    assert!(req.contains("forwarded: for=127.0.0.1;proto=http"), "{req}");
    assert!(req.contains("x-forwarded-for: 127.0.0.1"), "{req}");
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\na")
        .unwrap();
    assert!(read_head(&mut client).starts_with("HTTP/1.1 200"));
    assert!(gateway.get("/api").starts_with("HTTP/1.1 503"));
    let metrics = gateway.get("/metrics");
    assert!(
        metrics.contains(r#""active":1"#) && metrics.contains(r#""assignments":1"#),
        "{metrics}"
    );
    let scrape = gateway.get("/scrape");
    for expected in [
        "rama_proxy_requests_total{class=\"2xx\"} 1",
        "rama_proxy_requests_total{class=\"5xx\"} 0",
        "rama_proxy_rejected_total{reason=\"capacity\"} 1",
        "rama_proxy_response_headers_seconds_count 1",
        "rama_proxy_response_headers_seconds_bucket{le=\"+Inf\"} 1",
        "rama_proxy_connect_seconds_count 1",
        "rama_backend_active{target=",
        "rama_worker_rollbacks_total",
    ] {
        assert!(scrape.contains(expected), "{expected}: {scrape}");
    }
    let mut bytes = Vec::new();
    let _closed = client.read_to_end(&mut bytes);
    assert_eq!(bytes, b"a");
    assert!(gateway.get("/metrics").contains(r#""active":0"#));
}

#[test]
fn websocket_exchange_retains_capacity() {
    let backend = local();
    let mut gateway = Server::program(
        &format!(
            r#"
fn main() {{
    let origin = tcp.pool(["{}"]).http().websocket().max_in_flight(1);
    http.listen("127.0.0.1:0").serve(origin.reverse_proxy());
}}
"#,
            backend.local_addr().unwrap()
        ),
        &[],
    );
    let mut client = gateway.connect(gateway.addr);
    client.write_all(b"GET /chat HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").unwrap();
    let mut stream = accept_until(&backend);
    let req = read_head(&mut stream).to_lowercase();
    assert!(req.contains("upgrade: websocket"), "{req}");
    stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").unwrap();
    let response = read_head(&mut client);
    assert!(response.starts_with("HTTP/1.1 101"), "{response}");
    assert!(gateway.get("/").starts_with("HTTP/1.1 503"));
    let ping = [0x89, 0x80, 1, 2, 3, 4];
    client.write_all(&ping).unwrap();
    let mut received = [0; 6];
    stream.read_exact(&mut received).unwrap();
    assert_eq!(received, ping);
    stream.write_all(&[0x8a, 0]).unwrap();
    client.read_exact(&mut received[..2]).unwrap();
    assert_eq!(&received[..2], &[0x8a, 0]);
}

#[test]
fn incomplete_upload_deadline_does_not_blame_the_origin() {
    let backend = local();
    let mut gateway = Server::program(
        &format!(
            r#"
fn main() {{
    let origin = tcp.pool(["{}"]).http().header_timeout(time.seconds(1));

    let app = http.router()
        .get("/metrics", origin.metrics())
        .post("/upload", origin.reverse_proxy());

    http.listen("127.0.0.1:0").serve(app);
}}
"#,
            backend.local_addr().unwrap()
        ),
        &[],
    );
    let mut client = gateway.connect(gateway.addr);
    client.write_all(b"POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\n\r\na").unwrap();
    let mut stream = accept_until(&backend);
    assert!(read_head(&mut stream).starts_with("POST /upload "));
    assert!(read_head(&mut client).starts_with("HTTP/1.1 504"));
    let metrics = gateway.get("/metrics");
    assert!(
        metrics.contains(r#""failures":0"#) && metrics.contains(r#""active":0"#),
        "{metrics}"
    );

    let mut complete = gateway.connect(gateway.addr);
    complete.write_all(b"POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc").unwrap();
    let mut origin = accept_until(&backend);
    let mut request = Vec::new();
    while !request.ends_with(b"abc") {
        let mut buf = [0; 128];
        let n = origin.read(&mut buf).unwrap();
        assert_ne!(n, 0);
        request.extend_from_slice(&buf[..n]);
    }
    assert!(read_head(&mut complete).starts_with("HTTP/1.1 504"));
    let metrics = gateway.get("/metrics");
    assert!(metrics.contains(r#""failures":1"#), "{metrics}");
}

#[test]
fn http1_hooks_preserve_header_lines_through_the_proxy() {
    for preserve in [false, true] {
        let backend = local();
        let addr = backend.local_addr().unwrap();
        let mut gateway = Server::program(
            &format!(
                r#"
filtermap inbound(req: Request) {{
    accept req.remove_header("x-debug").append_header("X-Dup", "three")
}}

fn outbound(res: Response) -> Response {{
    res.remove_header("x-debug").append_header("Set-Cookie", "c=3")
}}

fn main() {{
    let origin = tcp.pool(["{addr}"]).http(){};
    let app = origin.reverse_proxy()
        .layers([http.middleware_named("inbound", "outbound")]);

    http.listen("127.0.0.1:0").serve(app);
}}
"#,
                if preserve { ".preserve_host()" } else { "" }
            ),
            &[],
        );
        let mut client = gateway.connect(gateway.addr);
        client.write_all(b"GET / HTTP/1.1\r\nX-Dup: one\r\nHOST: example.test\r\nX-Debug: remove\r\nx-dUp: two\r\nConnection: close\r\n\r\n").unwrap();
        let mut origin = accept_until(&backend);
        let req = read_head(&mut origin);
        let host = if preserve {
            "example.test".to_owned()
        } else {
            addr.to_string()
        };
        assert!(
            req.contains(&format!(
                "X-Dup: one\r\nHOST: {host}\r\nx-dUp: two\r\nX-Dup: three\r\n"
            )),
            "{req}"
        );
        origin.write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nX-Debug: remove\r\nX-Middle: here\r\nSET-cookie: b=2\r\nContent-Length: 0\r\n\r\n").unwrap();
        let res = read_head(&mut client);
        assert!(
            res.contains("Set-Cookie: a=1\r\nX-Middle: here\r\nSET-cookie: b=2\r\n"),
            "{res}"
        );
        assert!(res.contains("Set-Cookie: c=3\r\n"), "{res}");
        assert!(!res.to_ascii_lowercase().contains("x-debug"), "{res}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hooks_keep_duplicate_order_through_http2_origin() {
    use rama::{
        graceful::WeakScope,
        http::{Body, Request, Response, Version, server::HttpServer},
        service::service_fn,
    };

    let origin = rama::tcp::server::TcpListener::bind_socket(local().into(), WeakScope::detached())
        .await
        .unwrap();
    let addr = origin.local_addr().unwrap();
    let app = HttpServer::auto(WeakScope::detached()).service(service_fn(async |req: Request| {
        assert_eq!(req.version(), Version::HTTP_2);
        let received: Vec<_> = req
            .headers()
            .ordered_iter()
            .filter(|(k, _)| k.as_str().starts_with("x-"))
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
            .collect();
        let mut response = Response::new(Body::from(format!("{received:?}")));
        for (name, value) in [
            ("set-cookie", "a=1"),
            ("x-middle", "two"),
            ("set-cookie", "c=3"),
        ] {
            response.headers_mut().append(name, value.parse().unwrap());
        }
        Ok::<_, std::convert::Infallible>(response)
    }));
    let task = tokio::spawn(async move { origin.serve(app).await });
    let mut server = Server::program(
        &format!(
            r#"
filtermap inbound(req: Request) {{
    accept req
}}

fn outbound(res: Response) -> Response {{
    res
}}

fn main() {{
    let origin = tcp.pool(["{addr}"]).http().http2();
    let app = origin.reverse_proxy()
        .layers([http.middleware_named("inbound", "outbound")]);

    http.listen("127.0.0.1:0").serve(app);
}}
"#
        ),
        &[],
    );
    let reply = server.get_with_headers("/", "X-Dup: one\r\nX-Other: two\r\nX-Dup: three\r\n");
    task.abort();
    assert!(
        reply.contains(r#"[("x-dup", "one"), ("x-other", "two"), ("x-dup", "three")]"#),
        "{reply}"
    );
    assert!(
        reply.contains("set-cookie: a=1\r\nx-middle: two\r\nset-cookie: c=3\r\n"),
        "{reply}"
    );
}
