use super::*;

#[test]
fn http_routing() {
    let mut server = Server::start("http", &[]);
    for (path, status) in [("/health", 204), ("/app/name", 202), ("/missing", 404)] {
        let response = server.get(path);
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{response}"
        );
    }
}

#[test]
fn replace() {
    let mut server = Server::start("replace", &[]);
    let reply = server.get("/test.txt");
    assert!(
        reply.starts_with("HTTP/1.1 503") && !reply.contains("served by Rama"),
        "{reply}"
    );
}

#[test]
fn trusted_forwarded_client() {
    let mut server = Server::start("forwarded", &[]);
    assert!(server.get("/").starts_with("HTTP/1.1 403"));
    let headers = "X-Forwarded-For: 192.0.2.1\r\n";
    assert!(
        server
            .get_with_headers("/", headers)
            .starts_with("HTTP/1.1 204")
    );
    let mut server = Server::start("untrusted", &[]);
    assert!(
        server
            .get_with_headers("/", headers)
            .starts_with("HTTP/1.1 403")
    );
}

#[test]
fn invalid_programs_fail_before_startup() {
    let dir = rama::utils::fs::tempdir().unwrap();
    let path = dir.path().join("bad.roto");
    for src in [
        "fn foo() {}",
        r#"fn main() {
            serve.tls_managed(acme.lets_encrypt("state").tls_alpn01(["discard.example.org"]));
            serve.discard().bind("127.0.0.1:9881").mode("tls").start();
        }"#,
        r#"fn main() {
            serve.tls_managed(acme.lets_encrypt("state").http01(["fp.example.org"]));
            serve.fp().bind("127.0.0.1:9443").secure().start();
        }"#,
        r#"fn main() {
            serve.tls_managed(acme.lets_encrypt("state").tls_alpn01(["h3.example.org"]));
            serve.fp().bind("127.0.0.1:9443").secure().http_version("h3").start();
        }"#,
        r#"const BAD: Header = http.header("not a name", "bad");

           fn handle(req: Request) -> Response { http.response(204).set_header(BAD) }

           fn main() { http.listen("127.0.0.1:8080").serve(http.endpoint_named("handle")); }"#,
        r#"fn main() { http.listen("127.0.0.1:8080").capture_client_hello().serve(http.status(200)); }"#,
        "fn main() {}",
        r#"fn main() { let p = tcp.pool(["127.0.0.1:8000"]).http(); http.listen("127.0.0.1:0").serve(p.metrics()); }"#,
        r#"fn main() { let p = tcp.pool(["127.0.0.1:8000"]).http().max_in_flight(0); http.listen("127.0.0.1:0").serve(p.reverse_proxy()); }"#,
        r#"fn main() { http.listen("127.0.0.1:0").connection_rate(net.rate(0, time.seconds(1))).serve(http.status(200)); }"#,
        r#"fn main() { http.listen("127.0.0.1:0").download(net.bandwidth(10, time.seconds(1)).burst(0)).serve(http.status(200)); }"#,
        r#"fn main() { http.listen("127.0.0.1:0").max_connections(0).serve(http.status(200)); }"#,
        r#"fn main() { let p = tcp.pool(["127.0.0.1:8000"]).health_check().minimum_healthy(2); tcp.listen("127.0.0.1:0").serve(p); }"#,
        r#"fn main() { let b = net.bandwidth(8, time.seconds(1)); let p = tcp.pool(["127.0.0.1:8000"]).upload(b.quantum(2)).download(b.quantum(4)); tcp.listen("127.0.0.1:0").serve(p); }"#,
        r#"fn main() { let p = tcp.pool(["127.0.0.1:8000"]).healthy_after(0); tcp.listen("127.0.0.1:0").serve(p); }"#,
        r#"fn main() { let p = tcp.pool(["127.0.0.1:8000"]).health_check_interval(time.seconds(1)); tcp.listen("127.0.0.1:0").serve(p); }"#,
        r#"fn main() { let p = tcp.pool(["127.0.0.1:8000"]).http().header_timeout(time.seconds(0)); http.listen("127.0.0.1:0").serve(p.reverse_proxy()); }"#,
        r#"fn main() { let p = tcp.pool(["127.0.0.1:8000"]).http().http2().websocket(); http.listen("127.0.0.1:0").serve(p.reverse_proxy()); }"#,
        r#"fn main() { serve.echo().start(); http.listen("127.0.0.1:8080").serve(http.status(204)); }"#,
        r#"fn main() { serve.echo().start(); serve.discard().bind("127.0.0.1:8080").start(); }"#,
        r#"fn main() { serve.echo().start(); http.listen("127.0.0.1:9090"); }"#,
        r#"fn main() { serve.echo().start(); tcp.listen("127.0.0.1:9090"); }"#,
        r#"fn main() { serve.echo().start(); serve.discard(); }"#,
        r#"fn main() { http.listen("127.0.0.1:9090").serve(http.files("missing")); }"#,
        r#"fn main() { http.listen("127.0.0.1:9090").serve(http.router().not_found(http.status(400)).not_found(http.status(401))); }"#,
        r#"fn main() { http.listen("127.0.0.1:8080").serve(http.status(200)); http.listen("127.0.0.1:8080").serve(http.status(404)); }"#,
        r#"fn main() { http.listen("127.0.0.1:8080").serve(http.status(200).layers([http.allow_clients(net.networks_from_file("missing"))])); }"#,
    ] {
        fs::write(&path, src).unwrap();
        let out = Command::new(CLI)
            .args(["roto", "check"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(!out.status.success() && !out.stderr.is_empty(), "{src}");
    }
}

#[test]
fn standalone_http_services() {
    for (name, path, expected) in [
        ("fp", "/", "/consent"),
        ("fs", "/test.txt", "served by Rama"),
        ("http_test", "/method", "GET"),
        ("ip", "/", "127.0.0.1"),
    ] {
        let reply = Server::start(name, &[]).get(path);
        assert!(reply.contains(expected), "{name}: {reply}");
    }
}

#[test]
fn stream_utilities() {
    for name in ["echo", "discard"] {
        let mut server = Server::start(name, &[]);
        let mut stream = server.connect(server.addr);
        stream.write_all(b"echo").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).unwrap();
        if name == "echo" {
            assert_eq!(reply, b"echo");
        } else {
            assert!(reply.is_empty());
        }
    }

    let mut proxy = Server::start("proxy", &[]);
    let mut client = proxy.connect(proxy.addr);
    client.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);

    let mut icap = Server::start("icap", &[]);
    let mut client = icap.connect(icap.addr);
    client.write_all(b"OPTIONS icap://localhost/echo ICAP/1.0\r\nHost: localhost\r\nEncapsulated: null-body=0\r\n\r\n").unwrap();
    let head = read_head(&mut client);
    assert!(head.starts_with("ICAP/1.0 200"), "{head}");
}

#[test]
fn stunnel_pair_forwards_both_directions() {
    let backend = local();
    let exit = Server::start(
        "stunnel_exit",
        &[("127.0.0.1:8081", backend.local_addr().unwrap())],
    );
    let mut entry = Server::start("stunnel_entry", &[("127.0.0.1:8443", exit.addr)]);
    let mut client = entry.connect(entry.addr);
    client.write_all(b"ping").unwrap();

    let mut peer = accept_until(&backend);
    let mut data = [0; 4];
    peer.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"ping");
    peer.write_all(b"pong").unwrap();
    client.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"pong");
}

#[test]
fn affinity_key_is_validated_without_logging_its_value() {
    let dir = rama::utils::fs::tempdir().unwrap();
    let path = dir.path().join("affinity.roto");
    fs::write(
        &path,
        r#"
        fn main() {
            let pool = tcp.pool(["127.0.0.1:9001", "127.0.0.1:9002"])
                .balance_policy(net.client_ip_hash())
                .affinity_key_from_env("RAMA_AFFINITY_TEST_KEY");
            tcp.listen("127.0.0.1:0").serve(pool);
        }
    "#,
    )
    .unwrap();
    for (key, valid) in [
        ("malformed-key", false),
        ("0123456789abcdef0123456789abcdef", true),
    ] {
        let out = Command::new(CLI)
            .args(["roto", "check"])
            .arg(&path)
            .env("RAMA_AFFINITY_TEST_KEY", key)
            .output()
            .unwrap();
        assert_eq!(out.status.success(), valid, "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stderr).contains(key));
    }
}

#[test]
fn explicit_and_unknown_media_types() {
    let mut server = Server::program(
        r#"
fn main() {
    let app = http.router()
        .get("/raw", http.file("data.unknownextension"))
        .get("/html", http.file_with_mime("data.unknownextension", "text/html"));

    http.listen("127.0.0.1:0").serve(app);
}
"#,
        &[("data.unknownextension", "sample")],
    );
    for (path, expected) in [("/raw", "application/octet-stream"), ("/html", "text/html")] {
        assert!(
            server
                .get(path)
                .to_lowercase()
                .contains(&format!("content-type: {expected}"))
        );
    }
}

#[test]
fn startup_errors_include_unique_call_locations() {
    let dir = rama::utils::fs::tempdir().unwrap();
    let path = dir.path().join("bad.roto");
    for (binding, statement) in [
        (
            "max_connections",
            r#"http.listen("127.0.0.1:0").max_connections(0).serve(http.status(204));"#,
        ),
        (
            "max_connections",
            r#"http.listen("127.0.0.1:0").max_connections(4294967297).serve(http.status(204));"#,
        ),
        (
            "status",
            r#"http.listen("127.0.0.1:0").serve(http.status(65736));"#,
        ),
        (
            "healthy_after",
            r#"tcp.listen("127.0.0.1:0").serve(tcp.pool(["127.0.0.1:9000"]).healthy_after(4294967297));"#,
        ),
        (
            "unhealthy_after",
            r#"tcp.listen("127.0.0.1:0").serve(tcp.pool(["127.0.0.1:9000"]).unhealthy_after(4294967297));"#,
        ),
        (
            "minimum_healthy",
            r#"tcp.listen("127.0.0.1:0").serve(tcp.pool(["127.0.0.1:9000"]).minimum_healthy(4294967297));"#,
        ),
    ] {
        fs::write(&path, format!("fn main() {{\n    {statement}\n}}")).unwrap();
        let output = Command::new(CLI)
            .args(["roto", "check"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{statement}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("bad.roto:2:") && error.contains(binding),
            "{error}"
        );
    }
}

#[test]
fn invalid_limits_include_unique_call_locations() {
    let dir = rama::utils::fs::tempdir().unwrap();
    let path = dir.path().join("bad.roto");
    for (binding, policy) in [
        ("concurrency_limit", "http.concurrency_limit(0)"),
        ("concurrency_limit", "http.concurrency_limit(4294967297)"),
        (
            "rate",
            "http.rate_limit(net.rate(4294967297, time.seconds(1)))",
        ),
        (
            "burst",
            "http.rate_limit(net.rate(1, time.seconds(1)).burst(4294967297))",
        ),
        (
            "max_clients",
            "http.rate_limit_per_client(net.rate(1, time.seconds(1)).max_clients(4294967297))",
        ),
        (
            "ipv6_prefix",
            "http.rate_limit_per_client(net.rate(1, time.seconds(1)).ipv6_prefix(320))",
        ),
        ("body_limit", "http.body_limit(0)"),
        ("body_limit", "http.body_limit(octets.gib(17179869184))"),
        (
            "bandwidth",
            "http.download(net.bandwidth(octets.gib(17179869184), time.seconds(1)))",
        ),
        (
            "burst",
            "http.download(net.bandwidth(1, time.seconds(1)).burst(octets.gib(17179869184)))",
        ),
        (
            "quantum",
            "http.download(net.bandwidth(1, time.seconds(1)).quantum(octets.gib(17179869184)))",
        ),
    ] {
        let source = format!(
            "fn main() {{\n    let app = http.status(204).layers([{policy}]);\n    http.listen(\"127.0.0.1:0\").serve(app);\n}}"
        );
        fs::write(&path, source).unwrap();
        let output = Command::new(CLI)
            .args(["roto", "check"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{policy}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("bad.roto:2:") && error.contains(binding),
            "{error}"
        );
    }
}

#[test]
fn dual_stack_listeners() {
    let mut server = Server::start("dual", &[]);
    assert!(server.get("/").starts_with("HTTP/1.1 204"));

    server.addr = server.endpoint(true, &[]);
    assert!(server.get("/").starts_with("HTTP/1.1 204"));
}

#[cfg(any(unix, windows))]
#[test]
fn handoff_requires_a_stable_address() {
    let dir = rama::utils::fs::tempdir().unwrap();
    let path = dir.path().join("ephemeral.roto");
    fs::write(
        &path,
        r#"fn main() { http.listen("127.0.0.1:0").serve(http.status(204)); }"#,
    )
    .unwrap();

    let output = Command::new(CLI)
        .args(["serve", "--handoff", "-f"])
        .arg(path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("fixed listener port"));
}

#[test]
fn misspelled_request_filter_fails_check() {
    let dir = rama::utils::fs::tempdir().unwrap();
    let path = dir.path().join("misspelled.roto");
    fs::write(
        &path,
        r#"
filtermap handle_requst(req: Request) {
    if req.method() == "GET" { reject http.response(403) }
    accept req
}

fn handle_response(res: Response) -> Response { res }

fn main() {
    let app = http.status(204).layers([http.roto_layer()]);
    http.listen("127.0.0.1:8080").serve(app);
}
"#,
    )
    .unwrap();

    let result = Command::new(CLI)
        .args(["roto", "check"])
        .arg(path)
        .output()
        .unwrap();
    assert!(!result.status.success());
    let message = String::from_utf8_lossy(&result.stderr);
    assert!(
        message.contains("handle_requst") && message.contains("handle_request"),
        "{message}"
    );
}

#[test]
fn invalid_header_layers_fail_at_startup() {
    let dir = rama::utils::fs::tempdir().unwrap();
    let path = dir.path().join("bad.roto");
    for layer in [
        r#"http.remove_request_header("bad name")"#,
        r#"http.remove_response_headers_with_prefix("")"#,
        r#"http.remove_request_headers_with_prefix("x-bad:")"#,
        r#"http.set_request_header("bad name", "private-value")"#,
        r#"http.append_response_header("x-test", "private-value\nother")"#,
    ] {
        fs::write(
            &path,
            format!(
                r#"fn main() {{
            http.listen("127.0.0.1:8080").serve(http.status(204).layers([{layer}]));
        }}"#
            ),
        )
        .unwrap();
        let out = Command::new(CLI)
            .args(["roto", "check"])
            .arg(&path)
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{layer}");
        assert!(error.contains("invalid HTTP header"), "{error}");
        assert!(!error.contains("private-value"), "{error}");
    }
}
