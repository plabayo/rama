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
    assert_report_identity_and_sections(&lines);
    assert!(!lines.contains(r##"href="#report-tls""##));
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
    assert_api_settings(port, "--http2");
    let settings = json_block(&lines, "rama-h2-local-settings");
    assert!(
        settings
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry[0] == 4 && entry[1].is_u64())
    );
    assert!(lines.contains("HTTP/2 SETTINGS — server advertised"));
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
    assert_api_settings(h3_port, "--http3");
    let quic = json_block(&lines, "rama-quic-parameters");
    assert!(quic["local"]["initial_max_data"].is_u64());
    assert!(quic["peer"]["initial_max_data"].is_u64());
    assert!(quic["effective_idle_timeout_ms"].is_u64());
    assert!(lines.contains("HTTP/3 SETTINGS — server advertised"));
    assert_comparison_labels(&lines, ["Client advertised", "Server advertised"]);

    let lines =
        utils::RamaService::http(vec!["--http2", &format!("https://127.0.0.1:{port}/report")])
            .unwrap();
    assert!(
        lines.contains(&format!(r#"alt-svc: h3=":{h3_port}"; ma=86400"#)),
        "lines: {lines:?}"
    );
}

fn assert_api_settings(port: u16, protocol: &str) {
    for endpoint in ["fetch", "xml"] {
        let url = format!("https://127.0.0.1:{port}/api/{endpoint}/number/1");
        let (ok, body, stderr) = utils::RamaService::run_capture(&[
            "-k",
            protocol,
            "--json",
            "-d",
            r#"{"number":1}"#,
            &url,
        ])
        .unwrap();
        assert!(ok, "{stderr}");
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        let fp = &json["fp"];
        if protocol == "--http2" {
            assert!(fp["http_info"]["h2"]["local_settings"].is_array());
            assert!(fp["quic_parameters"].is_null());
        } else {
            assert!(fp["http_info"]["h3"]["local_settings"].is_array());
            assert!(fp["quic_parameters"]["local"]["initial_max_streams_bidi"].is_u64());
            assert!(fp["quic_parameters"]["peer"]["initial_max_streams_bidi"].is_u64());
        }
    }
}

fn json_block(page: &str, id: &str) -> serde_json::Value {
    let json = page
        .split_once(&format!(r#"id="{id}">"#))
        .unwrap()
        .1
        .split_once("</script>")
        .unwrap()
        .0;
    serde_json::from_str(json).unwrap()
}

fn assert_negotiated_tls(page: &str, alpn: &str) {
    assert_report_identity_and_sections(page);
    assert!(page.contains(r##"href="#report-tls""##));
    let negotiated = json_block(page, "rama-tls-negotiated");
    assert_eq!(negotiated["alpn"], alpn);
    assert!(negotiated["key_exchange_group"].is_string());
    assert!(negotiated["cipher_suite"].is_string());
    assert!(page.contains("TLS negotiated on this connection"));
    assert_comparison_labels(page, ["Client offered", "Used on this connection"]);
}

fn assert_report_identity_and_sections(response: &str) {
    assert_eq!(
        response.matches(r#"<table id="request-headers">"#).count(),
        1
    );
    let identity = response
        .lines()
        .find_map(|line| {
            let (name, value) = line.strip_prefix("< ")?.split_once(':')?;
            name.eq_ignore_ascii_case("server").then(|| value.trim())
        })
        .expect("fp response Server header");
    assert!(!identity.is_empty());
    assert!(response.contains(&format!(
        r#"<strong class="server-identity">{identity}</strong>"#
    )));
    let endpoints = response.split_once(r#"<div class="endpoints">"#).unwrap().1;
    let (client, server) = endpoints.split_once("<small>Server</small>").unwrap();
    assert!(client.contains("<small>Reported client IP</small><code>127.0.0.1</code>"));
    assert!(server.contains("<small>Request authority</small>"));
    assert!(response.contains(r#"<p class="request-line"><code>GET /report</code></p>"#));
    for id in ["context", "http", "transport", "source"] {
        assert!(response.contains(&format!(r##"href="#report-{id}""##)));
        assert!(response.contains(&format!(r#"id="report-{id}""#)));
    }
}

fn assert_comparison_labels(page: &str, labels: [&str; 2]) {
    for label in labels {
        assert!(page.contains(&format!(r#"<th scope="col">{label}</th>"#)));
        assert!(page.contains(&format!(
            r#"<span class="comparison-label" aria-hidden="true">{label}</span>"#
        )));
    }
}
