//! Exercise the public deployment file with local addresses and a private CA.
//! The CA requests a fresh TLS-ALPN-01 proof for each name on both orders.

mod acme;

use super::*;
use acme::{ACME, handshake, issue};
use rama::{
    crypto::{cert::LeafCertRequest, dep::rcgen, pem::PemEncode as _},
    tls::server::ServerAuthData,
    utils::fs::tempdir,
};
use std::{
    collections::BTreeMap,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, UdpSocket},
    process::Output,
};

const PUBLIC: &str = include_str!("../../../rama-fp/infra/public.roto");

type Bindings = BTreeMap<&'static str, SocketAddr>;

// DNS names routed to each local HTTPS listener, including same-site,
// cross-site and encrypted ClientHello aliases on the fingerprint service.
const ORIGINS: &[(&str, &[&str])] = &[
    ("ECHO", &["echo.ramaproxy.org"]),
    (
        "FP",
        &[
            "fp.ramaproxy.org",
            "ech.fp.ramaproxy.org",
            "fp.ss.ramaproxy.org",
            "fp.xss.ramaproxy.com",
        ],
    ),
    (
        "FP_H1",
        &[
            "h1.fp.ramaproxy.org",
            "h1.ech.fp.ramaproxy.org",
            "h1.fp.ss.ramaproxy.org",
            "h1.fp.xss.ramaproxy.com",
        ],
    ),
    (
        "FP_H2",
        &[
            "h2.fp.ramaproxy.org",
            "h2.ech.fp.ramaproxy.org",
            "h2.fp.ss.ramaproxy.org",
            "h2.fp.xss.ramaproxy.com",
        ],
    ),
    ("FP_H3", &["h3.fp.ramaproxy.org", "h3.ech.fp.ramaproxy.org"]),
    ("HTTP_TEST", &["http-test.ramaproxy.org"]),
    ("IPV4", &["ipv4.ramaproxy.org"]),
    ("IPV6", &["ipv6.ramaproxy.org"]),
];

fn assert_service(dir: &Path, addr: SocketAddr, name: &str, version: &str, secure: bool) {
    let out = request(dir, addr, name, version, secure);
    let response = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{name} {addr} {version}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let headers = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
    let protocol = format!("* http/{}", version.strip_prefix("--http").unwrap());
    assert!(
        headers.lines().any(|line| line.starts_with(&protocol)),
        "{name} expected {protocol}, got {headers}"
    );
    let matches = match name {
        "echo" => response.contains("public-echo-probe"),
        "http-test" => response.trim() == "GET",
        "ipv4" | "ipv6" => response.trim() == addr.ip().to_string(),
        "h3.fp" if version == "--http1.1" => headers.contains(&format!("h3=\":{}\"", addr.port())),
        _ => headers.contains("location: /consent"),
    };
    assert!(matches, "{name} {version} returned {headers} {response}");
}

fn request(dir: &Path, addr: SocketAddr, name: &str, version: &str, secure: bool) -> Output {
    let scheme = if secure { "https" } else { "http" };
    let host = format!("{name}.ramaproxy.org");
    let path = if name == "http-test" { "/method" } else { "/" };
    let port = addr.port();
    let mut cmd = Command::new(CLI);
    cmd.current_dir(dir)
        .args([
            "send",
            &format!("{scheme}://{host}:{port}{path}"),
            "--show-headers",
            "--fail",
            "--header",
            "x-probe: public-echo-probe",
            "--header",
            "Accept: text/plain",
            version,
            "--resolve",
            &format!("{host}:{port}:{}", addr.ip()),
            "--max-time",
            "5",
            "--cacert",
            "test-ca.pem",
            "--trace",
            "trace.log",
        ])
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .env("NO_COLOR", "1");
    for var in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ] {
        cmd.env_remove(var);
    }
    cmd.output().unwrap()
}

#[test]
fn public_services_share_managed_identity() {
    let auth = ServerAuthData::new_generated_ca(
        Default::default(),
        LeafCertRequest::new(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    )
    .unwrap();
    let root = auth.cert_chain.last().unwrap().to_pem();
    let backend = local();
    let issuer = tls::tls_forwarder(
        backend.local_addr().unwrap(),
        &format!("{}{root}", auth.cert_chain[0].to_pem()),
        &auth.private_key.to_pem(),
    );
    let origin = format!("https://{}", issuer.addr);
    let authority = || {
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), rcgen::Issuer::new(params, key))
    };
    let (cert, ca) = authority();
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("root.pem"), root).unwrap();
    fs::write(dir.path().join("test-ca.pem"), cert).unwrap();
    fs::write(dir.path().join("main.roto"), PUBLIC).unwrap();
    let guard = socket_setup();
    let mut sockets = vec![];
    let mut binds = BTreeMap::new();
    let mut addresses = Bindings::new();
    let mut plain = Bindings::new();
    for &(key, names) in ORIGINS {
        let local = if key == "IPV6" {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        for scheme in ["HTTP", "HTTPS"] {
            if key == "FP_H3" && scheme == "HTTP" {
                continue;
            }
            let (tcp, udp) = loop {
                let tcp = TcpListener::bind(local).unwrap();
                if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()) {
                    break (tcp, udp);
                }
            };
            let address = tcp.local_addr().unwrap();
            binds.insert(format!("RAMA_{key}_{scheme}_BIND"), address.to_string());
            if scheme == "HTTPS" {
                addresses.extend(names.iter().map(|&name| (name, address)));
            } else {
                plain.insert(names[0], address);
            }
            sockets.push((tcp, udp));
        }
    }
    let echo = addresses["echo.ramaproxy.org"];
    let http = plain["echo.ramaproxy.org"];
    let directory = dir.path().to_owned();
    let command = || {
        let mut cmd = Command::new(CLI);
        cmd.current_dir(&directory)
            .envs(&binds)
            .env("RAMA_ACME_DIRECTORY", format!("{origin}/directory"))
            .env("RAMA_ACME_TRUST_ROOTS", "root.pem");
        for var in [
            "DATABASE_URL",
            "RAMA_FP_STORAGE_COOKIE",
            "RAMA_IP_GEO_DB",
            "RAMA_TLS_ECH_KEYS",
            "RAMA_TLS_ECH_KEYS_FILE",
            "RAMA_TLS_REMOTE",
            "RAMA_TLS_KEY",
            "RAMA_TLS_CRT",
        ] {
            cmd.env_remove(var);
        }
        cmd
    };
    let mut defaults = command();
    for key in binds.keys() {
        defaults.env_remove(key);
    }
    let check = defaults
        .env_remove("RAMA_ACME_DIRECTORY")
        .env_remove("RAMA_ACME_TRUST_ROOTS")
        .args(["roto", "check", "main.roto"])
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    for value in ["", "invalid", &http.to_string()] {
        let check = command()
            .env("RAMA_FP_HTTP_BIND", value)
            .args(["roto", "check", "main.roto"])
            .output()
            .unwrap();
        assert!(!check.status.success(), "accepted {value}");
        let diagnostic = String::from_utf8_lossy(&check.stderr);
        let expected = if value == http.to_string() {
            value
        } else {
            "RAMA_FP_HTTP_BIND"
        };
        assert!(diagnostic.contains(expected), "{diagnostic}");
    }
    drop(sockets);
    let child = command()
        .args(["serve", "-f", "main.roto"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server {
        child,
        dir,
        addr: http,
    };
    drop(server.connect(http));
    drop(guard);
    // Until the first order completes, plaintext stays available and
    // secure listeners must not serve a fallback identity.
    assert!(
        request(server.dir.path(), http, "echo", "--http1.1", false)
            .status
            .success()
    );
    assert!(
        !request(server.dir.path(), echo, "echo", "--http1.1", true)
            .status
            .success()
    );
    for &(_, names) in ORIGINS {
        let name = names[0];
        assert!(
            handshake(addresses[name], name, b"\x02h2\x08http/1.1").is_none(),
            "{name} served a fallback certificate"
        );
    }
    let mut thumb = String::new();
    issue(&backend, &origin, &ca, None, &addresses, &mut thumb);
    let start = Instant::now();
    loop {
        let out = request(server.dir.path(), echo, "echo", "--http1.1", true);
        if out.status.success() {
            break;
        }
        assert!(
            start.elapsed() < WAIT,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        request(server.dir.path(), echo, "echo", "--http3", true)
            .status
            .success()
    );
    // Trust only a new root. A cached leaf on either listener now fails.
    let (renewed, new_ca) = authority();
    issue(
        &backend,
        &origin,
        &new_ca,
        Some(server.dir.path()),
        &addresses,
        &mut thumb,
    );
    fs::write(server.dir.path().join("test-ca.pem"), renewed).unwrap();
    let start = Instant::now();
    while !request(server.dir.path(), echo, "echo", "--http1.1", true)
        .status
        .success()
    {
        assert!(start.elapsed() < WAIT, "new certificate unavailable");
        thread::sleep(Duration::from_millis(50));
    }
    assert!(handshake(echo, "echo.ramaproxy.org", ACME).is_none());
    for &(key, names) in ORIGINS {
        let host = names[0];
        let name = host.strip_suffix(".ramaproxy.org").unwrap();
        if let Some(&addr) = plain.get(host) {
            let version = if key == "FP_H2" {
                "--http2"
            } else {
                "--http1.1"
            };
            assert_service(server.dir.path(), addr, name, version, false);
        }
        let versions: &[_] = match key {
            "FP_H1" => &["--http1.1"],
            "FP_H2" => &["--http2"],
            "FP_H3" => &["--http1.1", "--http3"],
            "IPV6" => &["--http1.1", "--http2"],
            _ => &["--http1.1", "--http2", "--http3"],
        };
        for &version in versions {
            assert_service(server.dir.path(), addresses[host], name, version, true);
        }
    }
    assert!(
        !request(server.dir.path(), echo, "unknown", "--http1.1", true)
            .status
            .success()
    );
    // On a direct listener the transport peer is authoritative, even with
    // plausible forwarding headers or an attempted PROXY protocol preface.
    let headers =
        "Accept: text/plain\r\nForwarded: for=192.0.2.99\r\nX-Forwarded-For: 192.0.2.99\r\n";
    for addr in [plain["ipv4.ramaproxy.org"], plain["ipv6.ramaproxy.org"]] {
        server.addr = addr;
        let response = server.get_with_headers("/", headers);
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(body.trim(), addr.ip().to_string());
    }
    for prefix in [
        &b"PROXY TCP4 192.0.2.99 192.0.2.7 1111 80\r\n"[..],
        &b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\xc0\0\x02\x63\xc0\0\x02\x07\x04\x57\0\x50"[..],
    ] {
        let mut io = server.connect(plain["ipv4.ramaproxy.org"]);
        let mut request = prefix.to_vec();
        request.extend_from_slice(
            b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept: text/plain\r\nConnection: close\r\n\r\n",
        );
        io.write_all(&request).unwrap();
        let mut response = Vec::new();
        if let Err(e) = io.read_to_end(&mut response) {
            assert_eq!(e.kind(), ErrorKind::ConnectionReset);
        }
        assert!(!response.starts_with(b"HTTP/1.1 200"));
    }
    for (name, version) in [("h1.fp", "--http2"), ("h2.fp", "--http1.1")] {
        let response = request(
            server.dir.path(),
            plain[format!("{name}.ramaproxy.org").as_str()],
            name,
            version,
            false,
        );
        assert!(
            !response.status.success(),
            "{name} unexpectedly accepted {version}"
        );
    }
    // Restore from the same private state with the issuer offline.
    let guard = socket_setup();
    drop(issuer);
    server.child.kill().unwrap();
    server.child.wait().unwrap();
    server.child = command()
        .args(["serve", "-f", "main.roto"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    drop(server.connect(echo));
    drop(guard);
    for version in ["--http1.1", "--http3"] {
        assert!(
            request(server.dir.path(), echo, "echo", version, true)
                .status
                .success()
        );
    }
}
