use super::*;
use rama::tls::boring::server::pem::watch_pem_bundle;

#[test]
fn https_identity_is_loaded_relative_to_script() {
    use rama::tls::boring::core::ssl::{SslConnector, SslMethod, SslVerifyMode};

    let dir = rama::utils::fs::tempdir().unwrap();
    let path = dir.path().join("main.roto");
    fs::write(
        &path,
        r#"
fn fingerprint(req: Request) -> Response {
    match req.ja4() {
        Some(value) => match req.ja3() {
            Some(legacy) => match req.peet_print() {
                Some(peet) => http.response(204)
                    .header("x-client-ja4", value)
                    .header("x-client-ja3", legacy)
                    .header("x-client-peet", peet),
                None => http.response(500),
            },
            None => http.response(500),
        },
        None => http.response(404),
    }
}

fn main() {
    http.listen("127.0.0.1:0")
        .tls("cert.pem", "key.pem")
        .capture_client_hello()
        .serve(http.endpoint_named("fingerprint"));
}
"#,
    )
    .unwrap();
    let check = || {
        Command::new(CLI)
            .args(["roto", "check"])
            .arg(&path)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(!check());
    fs::write(
        dir.path().join("cert.pem"),
        include_bytes!("../cli/utils/example_tls.crt"),
    )
    .unwrap();
    fs::write(
        dir.path().join("key.pem"),
        include_bytes!("../cli/utils/example_tls.key"),
    )
    .unwrap();
    assert!(check());
    let mut server = Server::launch(dir);
    let addr = server.addr;
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    let mut tls = connector
        .build()
        .connect(Some("localhost"), server.connect(addr))
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    let mut reader = std::io::BufReader::new(tls);
    while !reply.ends_with("\r\n\r\n") {
        assert_ne!(
            std::io::BufRead::read_line(&mut reader, &mut reply).unwrap(),
            0
        );
    }
    assert!(reply.starts_with("HTTP/1.1 204"), "{reply}");
    let reply = reply.to_ascii_lowercase();
    let digest = reply
        .lines()
        .find_map(|s| s.strip_prefix("x-client-ja3: "))
        .unwrap();
    assert_eq!(digest.len(), 32);
    assert!(reply.lines().any(|s| {
        s.strip_prefix("x-client-peet: ")
            .is_some_and(|p| !p.is_empty())
    }));
    let ja4 = reply
        .lines()
        .find_map(|s| s.strip_prefix("x-client-ja4: "))
        .unwrap();
    assert!(ja4.starts_with('t'), "{ja4}");
    assert_eq!(
        ja4.split('_').map(str::len).collect::<Vec<_>>(),
        [10, 12, 12]
    );
}

#[test]
fn verified_http2_origin_and_certificate_rotation() {
    use rama::{
        crypto::pem::PemEncode as _,
        tls::{
            boring::core::ssl::{SslConnector, SslMethod, SslVerifyMode},
            server::ServerAuthData,
        },
    };

    let identity = || {
        let auth =
            ServerAuthData::new_generated_ca(Default::default(), Default::default()).unwrap();
        let leaf = auth.cert_chain[0].to_pem();
        let ca = auth.cert_chain.last().unwrap().to_pem();
        let bundle = format!("{leaf}{ca}{}", auth.private_key.to_pem());
        (bundle, ca, auth.cert_chain[0].as_ref().to_vec())
    };
    let (bundle, ca, original) = identity();
    let parse = rama::tls::boring::server::pem::from_pem_bundle;
    parse(&format!("{bundle}{bundle}")).unwrap_err();
    parse(&format!("\u{feff}{bundle}")).unwrap();
    parse(&bundle.replace("BEGIN CERTIFICATE-----", "BEGIN CERTIFICATE-----  ")).unwrap();
    // Validation succeeded, but the renewal agent published a bad file before watcher startup.
    let startup_dir = rama::utils::fs::tempdir().unwrap();
    let path = startup_dir.path().join("startup.pem");
    fs::write(&path, "incomplete").unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    {
        let _entered = rt.enter();
        let scope = rama::graceful::Scope::new();
        assert!(watch_pem_bundle(&path, scope.clone_weak(), |_| (), |_| {}).is_err());
    }
    let key_start = bundle
        .find("-----BEGIN PRIVATE KEY-----")
        .unwrap_or_else(|| bundle.find("-----BEGIN EC PRIVATE KEY-----").unwrap());
    parse(&format!("{}{}", &bundle[key_start..], &bundle[..key_start])).unwrap_err();
    let mut origin = Server::program(
        r#"
fn inspect(req: Request) -> Response {
    if req.uri().has_path_prefix("/ready") {
        return http.response(204)
    }

    match req.akamai_h2() {
        Some(h2) => match req.ja4h() {
            Some(h) => http.text(f"{h} {h2}"),
            None => http.response(501),
        },
        None => http.response(505),
    }
}

fn main() {
    http.listen("127.0.0.1:0")
        .watch_tls("bundle.pem")
        .capture_http2()
        .serve(http.endpoint_named("inspect"));
}
"#,
        &[("bundle.pem", &bundle)],
    );
    let script = r#"
filtermap ingress(req: Request) {
    if req.method() == "TRACE" {
        reject http.response(405)
    }

    accept req
}

fn egress(res: Response) -> Response {
    match res.ja3s() {
        Some(legacy) => match res.ja4s() {
            Some(modern) => res.header("x-ja3s", legacy).header("x-ja4s", modern),
            None => http.response(501),
        },
        None => res,
    }
}

fn main() {
    let origin = tcp.pool(["ADDRESS"])
        .http()
        .tls("localhost")
        .trust_roots("ca.pem")
        .capture_server_hello()
        .http2()
        .health_check("/ready")
        .header_timeout(time.seconds(5))
        .idle_timeout(time.seconds(5));

    let proxy = origin.reverse_proxy()
        .layers([http.roto_layer_named("ingress", "egress")]);

    http.listen("127.0.0.1:0").serve(proxy);
}
"#
    .replace("ADDRESS", &origin.addr.to_string());
    let mut gateway = Server::program(&script, &[("ca.pem", &ca)]);
    let reply = gateway
        .get_with_headers("/", "Accept: text/plain\r\n")
        .to_lowercase();
    assert!(reply.starts_with("http/1.1 200"), "{reply}");
    assert!(
        reply.contains("x-ja3s: ") && reply.contains("x-ja4s: "),
        "{reply}"
    );
    let digest = reply.split_whitespace().last().unwrap();
    assert!(
        reply.contains("ge20")
            && digest.len() == 32
            && digest.bytes().all(|b| b.is_ascii_hexdigit()),
        "{reply}"
    );
    // Two members sharing a TLS name must still use separate connection pools.
    let other = Server::program(
        r#"
fn main() {
    http.listen("127.0.0.1:0")
        .watch_tls("bundle.pem")
        .serve(http.status(201));
}
"#,
        &[("bundle.pem", &bundle)],
    );
    let targets = format!(r#"{}", "{}"#, origin.addr, other.addr);
    let mut shared = Server::program(
        &script.replace(&origin.addr.to_string(), &targets),
        &[("ca.pem", &ca)],
    );
    let statuses: Vec<_> = (0..4)
        .map(|_| {
            let reply = shared.get_with_headers("/", "Accept: text/plain\r\n");
            reply[9..12].parse::<u16>().unwrap()
        })
        .collect();
    assert!(
        matches!(
            statuses.as_slice(),
            [200, 201, 200, 201] | [201, 200, 201, 200]
        ),
        "{statuses:?}"
    );

    let mut mismatch = Server::program(
        &script.replace("localhost", "other.invalid"),
        &[("ca.pem", &ca)],
    );
    assert!(mismatch.get("/").starts_with("HTTP/1.1 503"));

    // Read the presented bytes directly, independently of the verified gateway connection.
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    let connector = connector.build();
    let inspect = |origin: &mut Server| {
        let stream = connector
            .connect(Some("localhost"), origin.connect(origin.addr))
            .unwrap();
        stream.ssl().peer_certificate().unwrap().to_der().unwrap()
    };
    let publish = |server: &Server, contents: &str| {
        let temp = server.dir.path().join("next.pem");
        fs::write(&temp, contents).unwrap();
        fs::rename(temp, server.dir.path().join("bundle.pem")).unwrap();
    };
    assert_eq!(inspect(&mut origin), original);
    publish(&origin, "incomplete");
    thread::sleep(Duration::from_millis(200));
    assert_eq!(inspect(&mut origin), original);
    let (second, _, renewed) = identity();
    publish(&origin, &second);
    let start = Instant::now();
    while inspect(&mut origin) != renewed {
        assert!(start.elapsed() < WAIT);
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn stunnel_trusts_the_second_root_in_a_private_bundle() {
    use rama::{
        crypto::{cert::LeafCertRequest, pem::PemEncode as _},
        tls::server::ServerAuthData,
    };

    let issue = || {
        ServerAuthData::new_generated_ca(
            Default::default(),
            LeafCertRequest::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        )
        .unwrap()
    };
    let auth = issue();
    let ca = auth.cert_chain.last().unwrap().to_pem();
    let unrelated = issue().cert_chain.last().unwrap().to_pem();
    let chain = format!("{}{ca}", auth.cert_chain[0].to_pem());
    let origin = Server::program(
        r#"fn main() {
        http.listen("127.0.0.1:0").serve(http.status(204));
    }"#,
        &[],
    );

    let exit = tls_forwarder(origin.addr, &chain, &auth.private_key.to_pem());

    let entry = |roots: &str| {
        Server::program(
            &format!(
                r#"
fn main() {{
    serve.stunnel_entry()
        .bind("127.0.0.1:0")
        .connect("{}")
        .cacert("roots.pem")
        .start();
}}
"#,
                exit.addr
            ),
            &[("roots.pem", roots)],
        )
    };

    let mut trusted = entry(&format!("{unrelated}{ca}"));
    let reply = trusted.get("/");
    assert!(reply.starts_with("HTTP/1.1 204"), "{reply}");

    let mut untrusted = entry(&unrelated);
    let mut client = untrusted.connect(untrusted.addr);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    match client.read(&mut [0]) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        // Windows can abort the local connection when the TLS handshake fails.
        #[cfg(windows)]
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {}
        other => panic!("unexpected result with an unrelated root: {other:?}"),
    }
}

pub(super) fn tls_forwarder(backend: SocketAddr, chain: &str, key: &str) -> Server {
    Server::program(
        &format!(
            r#"
fn main() {{
    serve.stunnel_exit()
        .bind("127.0.0.1:0")
        .forward("{backend}")
        .cert("chain.pem")
        .key("key.pem")
        .start();
}}
"#
        ),
        &[("chain.pem", chain), ("key.pem", key)],
    )
}

// Exercise the fixture startup path through a private HTTPS directory.
// A temporary directory failure must not make an unissued identity usable.
#[test]
fn managed_identities_use_the_configured_directory() {
    use rama::{
        crypto::{cert::LeafCertRequest, pem::PemEncode as _},
        tls::server::ServerAuthData,
    };

    let auth = ServerAuthData::new_generated_ca(
        Default::default(),
        LeafCertRequest::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    )
    .unwrap();
    let ca = auth.cert_chain.last().unwrap().to_pem();
    let chain = format!("{}{ca}", auth.cert_chain[0].to_pem());
    let backend = local();
    let issuer = tls_forwarder(
        backend.local_addr().unwrap(),
        &chain,
        &auth.private_key.to_pem(),
    );

    // Two identities in managed_tls, including one shared by two listeners.
    // DNS dispatch uses only a local test secret and cannot reach a vendor.
    for (name, count) in [("managed_tls", 2), ("dns01", 1)] {
        let source = fs::read_to_string(fixtures().join(format!("{name}.roto")))
            .unwrap()
            .replace("ca.example", &issuer.addr.to_string())
            .replace(r#""state")"#, r#""state").trust_roots("root.pem")"#)
            .replace(":8080\"", ":0\"")
            .replace(":8443\"", ":0\"")
            .replace(":9443\"", ":0\"");
        let mut service =
            Server::program(&source, &[("root.pem", &ca), ("test-api-key.txt", "dummy")]);

        for _ in 0..count {
            let mut connection = accept_until(&backend);
            let request = read_head(&mut connection);
            assert!(request.starts_with("GET /directory HTTP/1.1"), "{request}");
            connection.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        }

        use rama::tls::boring::core::ssl::{SslConnector, SslMethod, SslVerifyMode};

        let (addr, host) = if name == "managed_tls" {
            (service.endpoint(true, &[]), "example.org")
        } else {
            (service.addr, "example.net")
        };
        let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
        tls.set_verify(SslVerifyMode::NONE);
        tls.build()
            .connect(Some(host), service.connect(addr))
            .unwrap_err();

        assert!(service.child.try_wait().unwrap().is_none());
    }
}
