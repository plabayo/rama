use super::*;

#[test]
fn http_quotas_bound_client_state_and_waiting() {
    let mut server = Server::program(
        r#"
fn main() {
    let edge = http.forwarded().x_forwarded_for().trusted_proxies([127.0.0.1/32]);
    let quota = net.rate(1, time.minutes(1)).max_clients(1).ipv6_prefix(128);
    let limited = http.status(204).layers([edge, http.rate_limit_per_client(quota)]);
    let paced = http.status(204).layers([
        http.timeout(time.millis(75)),
        http.rate_limit(net.rate(1, time.hours(1)).pace())
    ]);
    let app = http.router().get("/limit", limited).get("/paced", paced);

    http.listen("127.0.0.1:0").serve(app);
}
"#,
        &[],
    );
    for (ip, status) in [
        ("2001:db8::1", 204),
        ("2001:db8::2", 503),
        ("2001:db8::1", 429),
    ] {
        let reply = server.get_with_headers("/limit", &format!("X-Forwarded-For: {ip}\r\n"));
        assert!(reply.starts_with(&format!("HTTP/1.1 {status}")), "{reply}");
    }
    assert!(server.get("/paced").starts_with("HTTP/1.1 204"));
    assert!(server.get("/paced").starts_with("HTTP/1.1 504"));
}

#[test]
fn tcp_throughput_and_connection_limits() {
    let target = local();
    let mut server = Server::program(
        &format!(
            r#"
fn main() {{
    let cap = net.bandwidth(40, time.seconds(1)).burst(2).quantum(2);

    tcp.listen("127.0.0.1:0")
        .max_connections(1)
        .connection_rate_per_client(net.rate(4, time.minutes(1)))
        .upload(cap)
        .download(cap)
        .serve(tcp.pool(["{}"]));
}}
"#,
            target.local_addr().unwrap()
        ),
        &[],
    );
    let mut client = server.connect(server.addr);
    let mut peer = accept_until(&target);
    let mut rejected = server.connect(server.addr);
    let mut buf = [0; 8];
    match rejected.read(&mut buf) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("expected a closed connection, got {other:?}"),
    }
    {
        let start = Instant::now();
        client.write_all(b"12345678").unwrap();
        peer.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"12345678");
        assert!(start.elapsed() >= Duration::from_millis(130));
    }
    let start = Instant::now();
    peer.write_all(b"abcdefgh").unwrap();
    client.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"abcdefgh");
    assert!(start.elapsed() >= Duration::from_millis(130));
}

#[test]
fn backend_limits_pace_both_directions_on_tcp_and_http() {
    for http in [false, true] {
        let target = local();
        let listen = if http {
            r#"http.listen("127.0.0.1:0").serve(backends.http().reverse_proxy());"#
        } else {
            r#"tcp.listen("127.0.0.1:0").serve(backends);"#
        };
        let mut server = Server::program(
            &format!(
                r#"
fn main() {{
    let cap = net.bandwidth(2048, time.seconds(1)).burst(64).quantum(64);

    let backends = tcp.pool(["{}"])
        .upload(cap)
        .download(cap);

    {listen}
}}
"#,
                target.local_addr().unwrap()
            ),
            &[],
        );
        let mut client = server.connect(server.addr);
        let start = Instant::now();
        let data = "x".repeat(512);
        write!(
            client,
            "GET / HTTP/1.1\r\nHost: test\r\nX-Data: {data}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut peer = accept_until(&target);
        assert!(read_head(&mut peer).contains(&data));
        assert!(start.elapsed() >= Duration::from_millis(200));
        let start = Instant::now();
        write!(
            peer,
            "HTTP/1.1 200 OK\r\nContent-Length: 512\r\nConnection: close\r\n\r\n{data}"
        )
        .unwrap();
        drop(peer);
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.ends_with(&data));
        assert!(start.elapsed() >= Duration::from_millis(200));
    }
}

#[test]
fn layers_share_quota_only_when_reused() {
    let mut server = Server::program(
        r#"
fn main() {
    let rate = net.rate(1, time.minutes(1));
    let quota = http.rate_limit(rate);
    let ok = http.status(204);

    let app = http.router()
        .get("/a", ok.layers([quota]))
        .get("/b", ok.layers([quota]))
        .get("/c", ok.layers([http.rate_limit(rate)]))
        .get("/d", ok.layers([http.rate_limit(rate)]));

    http.listen("127.0.0.1:0").serve(app);
}
"#,
        &[],
    );
    for (route, status) in [
        ("/a", 204),
        ("/b", 429),
        ("/c", 204),
        ("/d", 204),
        ("/c", 429),
    ] {
        assert!(server.get(route).starts_with(&format!("HTTP/1.1 {status}")));
    }
}

#[test]
fn listener_rejects_excess_connections() {
    for name in ["connection_rate", "connection_rate_per_client"] {
        let mut server = Server::program(
            &format!(
                r#"
fn main() {{
    http.listen("127.0.0.1:0")
        .{name}(net.rate(1, time.minutes(1)))
        .serve(http.status(204));
}}
"#
            ),
            &[],
        );
        assert!(server.get("/").starts_with("HTTP/1.1 204"));
        let mut rejected = server.connect(server.addr);
        match rejected.read(&mut [0; 1]) {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("expected prompt connection rejection, got {other:?}"),
        }
    }
}
