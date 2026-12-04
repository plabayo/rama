use super::utils;

#[tokio::test]
#[ignore = "spawns rama processes"]
async fn test_http_fp() {
    utils::init_tracing();

    let server = utils::RamaService::serve_fp(0, false);
    let port = server.port();

    let lines = utils::RamaService::http(vec![&format!("http://127.0.0.1:{port}/report")]).unwrap();
    assert!(lines.contains("HTTP/1.1 200 OK"), "lines: {lines:?}");
    assert!(lines.contains("Fingerprint Report"), "lines: {lines:?}");
    assert!(lines.contains("Http Headers"), "lines: {lines:?}");
    assert!(!lines.contains("rama-tls-negotiated"));
}

#[tokio::test]
#[ignore = "spawns rama processes"]
async fn test_https_fp() {
    utils::init_tracing();

    let server = utils::RamaService::serve_fp(0, true);
    let port = server.port();

    let lines =
        utils::RamaService::http(vec![&format!("https://127.0.0.1:{port}/report")]).unwrap();
    assert!(lines.contains("HTTP/2.0 200 OK"), "lines: {lines:?}");
    assert!(lines.contains("Fingerprint Report"), "lines: {lines:?}");
    assert!(lines.contains("Http Headers"), "lines: {lines:?}");
    assert_negotiated_tls(&lines, "h2");
    assert!(
        lines.contains("TLS Client Hello — Header"),
        "lines: {lines:?}"
    );
}

#[tokio::test]
#[ignore = "spawns rama processes"]
async fn test_http3_fp() {
    utils::init_tracing();

    let mut server = utils::RamaService::serve_fp(0, true);
    let port = server.port();
    let h3_port = server.http3_port();

    let lines = utils::RamaService::http(vec![
        "--http3",
        &format!("https://127.0.0.1:{h3_port}/report"),
    ])
    .unwrap();
    assert!(lines.contains("HTTP/3.0 200 OK"), "lines: {lines:?}");
    assert!(lines.contains("Fingerprint Report"), "lines: {lines:?}");
    assert!(lines.contains("Http Headers"), "lines: {lines:?}");
    assert!(lines.contains("HTTP/3 SETTINGS"), "lines: {lines:?}");
    assert_negotiated_tls(&lines, "h3");

    let lines =
        utils::RamaService::http(vec!["--http2", &format!("https://127.0.0.1:{port}/report")])
            .unwrap();
    assert!(
        lines.contains(&format!(r#"alt-svc: h3=":{h3_port}"; ma=86400"#)),
        "lines: {lines:?}"
    );
}

fn assert_negotiated_tls(page: &str, alpn: &str) {
    let json = page
        .split_once(r#"id="rama-tls-negotiated">"#)
        .unwrap()
        .1
        .split_once("</script>")
        .unwrap()
        .0;
    let negotiated: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(negotiated["alpn"], alpn);
    assert!(negotiated["key_exchange_group"].is_string());
    assert!(negotiated["cipher_suite"].is_string());
    assert!(page.contains("TLS negotiated on this connection"));
}
