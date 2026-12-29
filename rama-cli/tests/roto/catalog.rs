use super::*;

#[test]
fn check_every_program() {
    for file in fs::read_dir(fixtures()).unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_none_or(|x| x != "roto") {
            continue;
        }
        let result = Command::new(CLI)
            .args(["roto", "check"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{path:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        )
    }
}

#[test]
fn default_cli_includes_roto_reference() {
    for args in [
        vec!["roto", "docs", "fastcgi"],
        vec!["roto", "docs", "--html"],
    ] {
        let out = Command::new(CLI).args(&args).output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success());
        assert!(text.contains("fastcgi.php_fpm"));
        if args[2] == "--html" {
            assert!(text.starts_with("<!doctype html>"));
            assert!(text.contains("<svg"));
            assert!(text.contains("https://ramaproxy.org/docs/rama/net/address/ip/struct.IpNetPolicy.html#method.except"));
            assert!(!text.contains("<!--logo-->"));
            assert!(text.contains("<b>Rust</b> <span>rama::<wbr>serve::<wbr>service::<wbr>reverse_proxy::<wbr>Upstream::<wbr>build</span></a>"));
            assert!(text.contains("TcpPool.balance_policy"));
            assert!(text.contains("Echo.timeout</a>("));
            assert!(text.contains(r##"href="#http.compression""##));
            assert!(text.contains(r##"class="result" href="#HttpLayer""##));
            assert!(text.contains(r##"List[<a class="argument" href="#HttpLayer""##));
            assert!(text.contains("Values: tcp, udp, tls, http, https"));
            assert!(text.contains("Default: http"));
            assert!(text.contains("NLnet Labs"));
            assert!(text.contains("examples/src/roto_custom.rs"));
            assert!(text.contains("examples/src/roto_custom.roto"));
            assert!(!text.contains("<!--usage-->"));
            assert!(text.contains("<code>time.seconds(30)</code>"));
            assert!(text.contains(r#"<div id="overview"><h2>Namespaces</h2>"#));
            assert!(!text.contains("<!--build-->"));
            let count = text.matches(r#"<article class="example" "#).count();
            assert!(count > 0);
            assert_eq!(
                text.matches(r#"<a class="download" download=""#).count(),
                count + 3
            );
            assert!(
                text.contains(r#"download="gateway.roto" href="data:text/plain;charset=utf-8,"#)
            );
        } else {
            assert!(!text.contains("Echo."))
        }
    }
}

#[test]
fn manual_topics_use_the_registered_reference() {
    let output = Command::new(CLI)
        .args(["roto", "docs", "--man"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let manual = String::from_utf8(output.stdout).unwrap();
    assert!(manual.contains(".SH NAVIGATION"));
    assert!(manual.contains(".SS gateway.roto"));
    assert!(manual.contains("net.least_connections()"));
    assert!(manual.contains(".SH REFERENCE"));
    assert!(manual.contains("Echo.mode(value: String)"));

    for (topic, expected) in [
        ("Echo.mode", "Echo.mode(value: String)"),
        ("examples", "examples.portal"),
        ("examples.ingress", "net.least_connections()"),
        ("examples.hooks.middleware", ".SS hooks.middleware.roto"),
    ] {
        let out = Command::new(CLI)
            .args(["roto", "docs", "--man", topic])
            .output()
            .unwrap();
        assert!(out.status.success());
        let manual = String::from_utf8(out.stdout).unwrap();
        assert!(manual.starts_with(".TH RAMA-ROTO 7 "));
        assert!(manual.contains(expected), "{manual}");
        if topic == "examples.hooks.middleware" {
            assert!(!manual.contains(".SH RUN"));
        }
        if topic == "examples.ingress" {
            assert!(manual.contains(r"rama serve \-f ingress.roto"));
        }
        assert!(!manual.contains("<!doctype html>"));
    }

    let conflict = Command::new(CLI)
        .args(["roto", "docs", "--html", "--man"])
        .output()
        .unwrap();
    assert!(!conflict.status.success());
}

#[test]
fn editor_catalog_and_snippets() {
    let export = |flag| {
        let out = Command::new(CLI)
            .args(["roto", "docs", flag])
            .output()
            .unwrap();
        assert!(out.status.success());
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let api = export("--json");
    let snippets = export("--snippets");
    assert_eq!(api["schema_version"], 1);
    let symbols = &api["symbols"];
    assert_eq!(symbols["Uri.host"]["result"], "Optional[Host]");
    assert_eq!(symbols["Uri.path"]["result"], "Path");
    assert_eq!(symbols["Request.ja4"]["result"], "Optional[String]");
    for (name, path) in [
        ("Uri", "net/uri/struct.Uri.html"),
        ("Uri.host", "net/uri/struct.Uri.html#method.host"),
        (
            "Path.segment",
            "net/uri/struct.PathRef.html#method.segments",
        ),
        (
            "QuicListener.start",
            "serve/service/quic_ingress/struct.QuicIngress.html#method.prepare",
        ),
    ] {
        assert_eq!(
            symbols[name]["rust"],
            format!("https://ramaproxy.org/docs/rama/{path}")
        );
    }
    assert_eq!(symbols["TcpPool"]["kind"], "type");
    for policy in ["least_connections", "client_ip_hash"] {
        assert_eq!(symbols[format!("net.{policy}")]["result"], "BalancePolicy");
        assert!(symbols.get(format!("tcp.{policy}")).is_none());
    }
    assert_eq!(symbols["http.listen"]["result"], "HttpListener");
    assert_eq!(symbols["HttpUpstream.reverse_proxy"]["kind"], "method");
    assert_eq!(
        symbols["HttpUpstream.health_check_interval"]["parameters"][0]["type"],
        "Duration"
    );
    assert_eq!(
        snippets["http.listen"]["body"],
        r#"http.listen("${1:address}")$0"#
    );
    for (name, value) in symbols.as_object().unwrap() {
        assert_eq!(
            snippets.get(name).is_some(),
            value["kind"] != "type",
            "{name}"
        );
    }
}

#[test]
fn editor_completion_uses_receiver_and_never_runs_the_buffer() {
    use serde_json::json;

    let mut process = Command::new(CLI)
        .args(["roto", "lsp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut writer = process.stdin.take().unwrap();
    writer.write_all(b"Content-Length: 1\r\n\r\n{").unwrap();
    let uri = "file:///nonexistent/editor.roto";
    let line = " let site = tcp.pool([\"🏠\"]).http(); site.";
    for msg in [
        json!({"id":1,"method":"initialize"}),
        json!({"method":"textDocument/didOpen","params":{"textDocument":{"uri":uri,"text":line}}}),
        json!({"id":2,"method":"textDocument/completion","params":{"textDocument":{"uri":uri},"position":{"line":0,"character":line.encode_utf16().count()}}}),
        json!({"method":"textDocument/didChange","params":{"textDocument":{"uri":uri},"contentChanges":[{"text":"http."}]}}),
        json!({"id":3,"method":"textDocument/completion","params":{"textDocument":{"uri":uri},"position":{"line":0,"character":5}}}),
        json!({"id":4,"method":"shutdown"}),
        json!({"method":"exit"}),
    ] {
        let payload = msg.to_string();
        write!(
            writer,
            "Content-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        )
        .unwrap();
    }
    drop(writer);
    let output = process.wait_with_output().unwrap();
    assert!(output.status.success());
    let mut frames = std::str::from_utf8(&output.stdout).unwrap();
    for id in 0..=4 {
        let (header, bytes) = frames.split_once("\r\n\r\n").unwrap();
        let size = header
            .strip_prefix("Content-Length: ")
            .unwrap()
            .parse::<usize>()
            .unwrap();
        let (payload, rest) = bytes.split_at(size);
        frames = rest;
        let msg: serde_json::Value = serde_json::from_str(payload).unwrap();
        if id == 0 {
            assert!(msg["id"].is_null());
            assert_eq!(msg["error"]["code"], -32700);
            continue;
        }
        assert_eq!(msg["id"], id);
        if id == 2 || id == 3 {
            let items = msg["result"].as_array().unwrap();
            assert_eq!(
                items.iter().any(|entry| entry["label"] == "health_check"),
                id == 2
            );
            assert_eq!(items.iter().any(|entry| entry["label"] == "file"), id == 3);
        }
    }
    assert!(frames.is_empty());
}
