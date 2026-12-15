//! Exercise the public CLI with isolated collections and a loopback origin.

#![cfg(test)]

use std::{
    fs,
    io::{Read as _, Write as _},
    net::TcpListener,
    path::PathBuf,
    process::{Command, Output},
    time::Duration,
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("rama-file-{:016x}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, path: &str, data: impl AsRef<[u8]>) {
        fs::write(self.0.join(path), data).unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rama"))
            .args(args)
            .current_dir(&self.0)
            .env("NO_PROXY", "*")
            .env("no_proxy", "*")
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let result = self.run(args);
        assert!(
            result.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn file_environment_and_selection() {
    let f = Fixture::new();
    f.write(
        "a.rest",
        concat!(
            "@host=default\n### First\nGET https://{{host}}/one\n",
            "### Second\n# @name login\nPOST https://{{host}}/two\n",
            "X-Id: {{id}}\nAuthorization: Bearer {{secret}}\n\nhello"
        ),
    );

    f.write(
        "http-client.env.json",
        r#"{"dev":{"host":"public.test","SSLConfiguration":{"verifyHostCertificate":false},"id":123,"secret":"public"}}"#,
    );
    f.write(
        "http-client.private.env.json",
        r#"{"dev":{"host":"private.test","secret":"private"}}"#,
    );

    f.write(
        "mixed.http",
        "GET https://broken HTTP/4\n### ok\nGET https://example.test/ok",
    );
    let selected = f.ok(&[
        "send",
        "--replay",
        "mixed.http",
        "--select-name",
        "ok",
        "--http-file",
    ]);
    assert!(selected.contains("example.test/ok"));

    let summary = f.ok(&["inspect", "a.rest"]);
    assert!(summary.contains("{{host}}/one") && summary.contains("login"));
    let single = f.ok(&[
        "send",
        "--replay",
        "a.rest",
        "--select",
        "1",
        "--http-env",
        "dev",
        "--http-file",
    ]);
    assert!(single.contains("private.test/one") && !single.contains("/two"));

    let out = f.ok(&[
        "send",
        "--replay",
        "a.rest",
        "--select-name",
        "login",
        "--http-env",
        "dev",
        "--http-var",
        "host=override.test",
        "--http-file",
    ]);
    assert!(
        out.contains("POST https://override.test/two")
            && out.contains("123")
            && !out.contains("private")
    );
    let all = f.ok(&[
        "--replay",
        "a.rest",
        "--http-env",
        "dev",
        "--http-file",
        "--preserve-sensitive",
    ]);
    assert!(all.contains("Bearer private") && all.contains("/one") && all.contains("/two"));

    for args in [
        &["--http-file"][..],
        &["--select", "0", "--http-file"],
        &["--select-name", "absent", "--http-file"],
        &["--all", "--http-file"],
    ] {
        let mut argv = vec!["send", "--replay", "a.rest"];
        argv.extend_from_slice(args);
        assert!(!f.run(&argv).status.success(), "{args:?}");
    }
}

#[test]
fn sidecar_round_trip() {
    let f = Fixture::new();
    f.write("input.bin", [0, 0xff, 0x0a]);
    f.ok(&[
        "send",
        "--http-file",
        "--http-write-body-files",
        "-o",
        "body.http",
        "-d",
        "@input.bin",
        "--binary",
        "https://example.test/",
    ]);

    let doc = fs::read_to_string(f.0.join("body.http")).unwrap();
    let name = doc.split_once("\n< ").unwrap().1.trim();
    assert_eq!(fs::read(f.0.join(name)).unwrap(), [0, 255, 10]);
    assert!(
        !f.run(&["send", "--replay", "body.http", "--http-file"])
            .status
            .success()
    );
    f.ok(&[
        "send",
        "--replay",
        "body.http",
        "--http-read-body-files",
        "--http-file",
        "--http-write-body-files",
        "-o",
        "round.http",
    ]);

    let doc = fs::read_to_string(f.0.join("round.http")).unwrap();
    assert_eq!(
        fs::read(f.0.join(doc.split_once("\n< ").unwrap().1.trim())).unwrap(),
        [0, 255, 10]
    );
}

#[test]
fn reject_unsafe_inputs() {
    let f = Fixture::new();

    for raw in [
        "GET file:///etc/hosts",
        "GET data:text/plain,abc",
        "GET https://user:pass@example.test",
        "POST https://example.test\n\n< ../test",
        "POST https://example.test\n\n< /etc/hosts",
        "GET https://example.test\nProxy-Authorization: secret",
        "GET https://example.test\n\n> {% script %}",
    ] {
        f.write("bad.http", raw);

        let result = f.run(&[
            "send",
            "--replay",
            "bad.http",
            "--http-read-body-files",
            "--http-file",
        ]);
        let error = String::from_utf8_lossy(&result.stderr);
        let expected = if raw.contains("\n< ") {
            "relative path"
        } else if raw.contains("> {%") {
            "response directives"
        } else {
            "absolute HTTP(S)"
        };
        assert!(
            !result.status.success() && error.contains(expected),
            "{raw}: {error}"
        );
    }

    #[cfg(unix)]
    {
        let other = Fixture::new();
        other.write("secret", "no");
        std::os::unix::fs::symlink(other.0.join("secret"), f.0.join("link")).unwrap();
        f.write("bad.http", "POST https://example.test\n\n< link");
        assert!(
            !f.run(&[
                "send",
                "--replay",
                "bad.http",
                "--http-read-body-files",
                "--http-file"
            ])
            .status
            .success()
        );
    }
}

#[test]
fn preflight_and_replay() {
    let f = Fixture::new();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    f.write(
        "run.http",
        format!("GET http://{addr}/first\n###\nGET {{{{missing}}}}"),
    );
    assert!(
        !f.run(&["send", "--replay", "run.http", "--max-time", "2"])
            .status
            .success()
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    f.write(
        "run.http",
        format!("# @no-redirect\nGET http://{addr}/first\n###\nGET http://{addr}/second"),
    );

    let origin = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);

        for (path, status, body) in [
            ("/first", "302 Found", "one"),
            ("/second", "302 Found", "hop"),
            ("/final", "200 OK", "two"),
        ] {
            let mut socket = loop {
                if let Ok((socket, _)) = listener.accept() {
                    break socket;
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            assert!(request.starts_with(format!("GET {path} ").as_bytes()));
            write!(
                socket,
                "HTTP/1.1 {status}\r\nConnection: close\r\n\
                  Content-Length: 3\r\nLocation: /final\r\n\r\n{body}"
            )
            .unwrap();
        }
    });
    let text = f.ok(&["send", "--replay", "run.http", "-L", "--max-time", "5"]);
    origin.join().unwrap();
    assert!(text.contains("one") && text.contains("two"), "{text}");
}

#[test]
fn har_selection_and_binary() {
    let f = Fixture::new();

    let mut doc: serde_json::Value =
        serde_json::from_slice(include_bytes!("fixtures/example.har")).unwrap();
    let req = &mut doc["log"]["entries"][1]["request"];
    req["bodySize"] = 4.into();
    req["postData"]["text"] = "test".into();
    f.write("capture.har", doc.to_string());

    let out = f.ok(&[
        "send",
        "--replay",
        "capture.har",
        "--http-file",
        "--select",
        "2",
    ]);
    assert!(out.contains("\n\ntest\n") && !out.contains("index.html"));
    let req = &mut doc["log"]["entries"][1]["request"];
    req["bodySize"] = 3.into();
    req["postData"]["text"] = "AP8K".into();
    f.write("capture.har", doc.to_string());
    f.ok(&[
        "send",
        "--replay",
        "capture.har",
        "--http-file",
        "--select",
        "1-2",
        "--http-write-body-files",
        "-o",
        "capture.http",
    ]);

    let doc = fs::read_to_string(f.0.join("capture.http")).unwrap();
    assert!(doc.contains("index.html"));
    let name = doc.split_once("\n< ").unwrap().1.trim();
    assert_eq!(fs::read(f.0.join(name)).unwrap(), [0, 255, 10]);
}

#[test]
fn preview_controls_and_replay_directives() {
    let f = Fixture::new();
    f.write(
        "file.http",
        "### \x1b[31mred\x07\nGET https://example.test/\x1b[5m",
    );

    let summary = f.ok(&["inspect", "file.http"]);
    assert!(!summary.contains(['\x1b', '\x07']));
    f.write(
        "file.http",
        concat!(
            "# @disabled\nGET https://example.test/skip\n###\n",
            "# @no-cookie-jar\nGET https://example.test/ok HTTP/2"
        ),
    );
    let output = f.ok(&["send", "--replay", "file.http", "--http-file"]);
    assert!(
        output.contains("/ok HTTP/2") && !output.contains("skip"),
        "{output}"
    );

    for (directive, reason) in [
        ("note", "confirmation"),
        ("no-log", "conflicts"),
        ("loop", "unsupported execution"),
        ("timeout", "--max-time"),
        ("connection-timeout", "--connect-timeout"),
    ] {
        f.write(
            "file.http",
            format!("# @{directive}\nGET https://example.test"),
        );
        let output = f.run(&["send", "--replay", "file.http", "--http-file", "--verbose"]);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && error.contains(reason),
            "{error}"
        );
    }
}

#[test]
fn incomplete_har_export_rolls_back() {
    let f = Fixture::new();

    let mut doc: serde_json::Value =
        serde_json::from_slice(include_bytes!("fixtures/example.har")).unwrap();
    doc["log"]["entries"][2]["request"]["bodySize"] = 32.into();
    f.write("in.har", doc.to_string());
    let args = [
        "send",
        "--replay",
        "in.har",
        "--http-file",
        "--select",
        "2, 3",
        "--http-write-body-files",
        "-o",
        "out.http",
    ];

    let stdout = f.run(&args[..6]);
    assert!(!stdout.status.success());
    // Streaming stdout retains earlier valid records on a late failure.
    assert_eq!(
        String::from_utf8(stdout.stdout)
            .unwrap()
            .matches("###")
            .count(),
        1
    );

    let result = f.run(&args);
    assert!(!result.status.success());
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(
        error.contains("HAR entry") && error.contains(r#"entry="3""#),
        "{error}"
    );
    assert_eq!(fs::read_dir(&f.0).unwrap().count(), 1);
    f.write("out.http", "existing");
    assert!(!f.run(&args).status.success());
    assert_eq!(fs::read(f.0.join("out.http")).unwrap(), b"existing");
}

#[test]
fn export_rolls_back_the_whole_collection() {
    let f = Fixture::new();
    f.write(
        "in.http",
        "POST https://example.test/a\n\nfirst\n###\nGET https://example.test/b\nX-Test: {{value}}",
    );
    for extra in [&[][..], &["--http-write-body-files"][..]] {
        let args = [
            "send",
            "--replay",
            "in.http",
            "--http-file",
            "-o",
            "out.http",
            "--http-var",
            "value={{literal}}",
        ];
        let result = f.run(&[args.as_slice(), extra].concat());
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("unrepresentable header"));
        assert_eq!(fs::read_dir(&f.0).unwrap().count(), 1);
    }
}

#[test]
fn existing_sidecar_is_preserved_and_named() {
    let f = Fixture::new();
    f.write("in.http", "POST https://example.test\n\nbody");
    f.write("out.1.bin", "existing");
    let result = f.run(&[
        "send",
        "--replay",
        "in.http",
        "--http-file",
        "--http-write-body-files",
        "-o",
        "out.http",
    ]);
    assert!(!result.status.success());
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(error.contains("out.1.bin"), "{error}");
    assert_eq!(fs::read(f.0.join("out.1.bin")).unwrap(), b"existing");
    assert!(!f.0.join("out.http").exists());
}

#[test]
fn export_options_stay_out_of_the_viewer() {
    let f = Fixture::new();
    let viewer = f.ok(&["inspect", "--help"]);
    let export = f.ok(&["send", "--help"]);
    for flag in [
        "--http-file",
        "--select",
        "--output",
        "--http-write-body-files",
        "--preserve-sensitive",
    ] {
        assert!(!viewer.contains(flag), "{viewer}");
        assert!(export.contains(flag), "{export}");
    }
    for args in [
        &["inspect"][..],
        &["inspect", "a.har", "--http-write-body-files"],
        &["send", "--replay", "a.har", "--http-write-body-files"],
        &[
            "send",
            "--replay",
            "a.har",
            "--http-file",
            "--har",
            "out.har",
        ],
        &["send", "--replay", "a.har", "--preserve-sensitive"],
    ] {
        assert_eq!(f.run(args).status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn http_file_replay_selection_and_secret_policy() {
    let f = Fixture::new();
    f.write(
        "requests.http",
        concat!(
            "GET https://example.test/one\nAuthorization: Bearer private\n",
            "###\nGET https://example.test/two\n",
            "###\nGET https://example.test/three\n",
            "###\nGET https://example.test/four",
        ),
    );

    let args = [
        "send",
        "--replay",
        "requests.http",
        "--http-file",
        "--select",
        "3-4,1,3",
    ];
    let result = f.ok(&args);
    assert!(!result.contains("private") && !result.contains("/two"));
    assert_eq!(result.matches("/three").count(), 1);
    assert!(result.find("/one").unwrap() < result.find("/three").unwrap());
    assert!(result.contains("/four"));

    let secret = f.ok(&[args.as_slice(), &["--preserve-sensitive"]].concat());
    assert!(secret.contains("Bearer private"));

    for extra in [
        &["--har", "capture.har"][..],
        &["--har-preserve-sensitive"],
        &["--all"],
    ] {
        assert!(!f.run(&[args.as_slice(), extra].concat()).status.success());
    }
    assert!(!f.0.join("capture.har").exists());
}

#[test]
fn har_replay_validates_before_connecting_and_rebuilds_transport_headers() {
    let f = Fixture::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let mut doc: serde_json::Value =
        serde_json::from_slice(include_bytes!("fixtures/example.har")).unwrap();
    let first = &mut doc["log"]["entries"][0]["request"];
    first["url"] = format!("http://{address}/live").into();
    first["httpVersion"] = "HTTP/1.1".into();
    first["headers"] = serde_json::json!([
        {"name":"Host", "value":"stale.test"},
        {"name":"Connection", "value":"x-drop"},
        {"name":"X-Drop", "value":"transport"},
        {"name":":authority", "value":"stale.test"},
        {"name":"Content-Length", "value":"42"},
        {"name":"Proxy-Authorization", "value":"secret"}
    ]);
    doc["log"]["entries"][1]["request"]["bodySize"] = 10000.into();
    f.write("requests.HAR", doc.to_string());
    let args = ["send", "--replay", "requests.HAR", "--max-time", "3"];
    let result = f.run(&args);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("incomplete HAR"));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    let origin = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut socket = loop {
            if let Ok((socket, _)) = listener.accept() {
                break socket;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        };
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            socket.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        assert!(head.starts_with("get /live http/1.1"));
        assert!(head.contains(&format!("host: {address}")));
        for stale in ["stale.test", "x-drop", "secret", "content-length: 42"] {
            assert!(!head.contains(stale), "{head}");
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });

    assert!(
        f.ok(&[args.as_slice(), &["--select", "1"]].concat())
            .contains("ok")
    );
    origin.join().unwrap();
}

#[test]
fn names_and_numbers_form_a_union_in_file_order() {
    let f = Fixture::new();
    f.write(
        "names.http",
        concat!(
            "### Start, here\nGET https://example.test/one\n",
            "### Login\n# @name login\nGET https://example.test/two\n",
            "### finish\n# @name finish\n# @disabled\nGET https://example.test/three\n",
            "### Other\nGET https://example.test/four\n",
        ),
    );

    let output = f.ok(&[
        "send",
        "--replay",
        "names.http",
        "--http-file",
        "--select-name",
        "finish",
        "--select-name",
        "Start, here",
        "--select-name",
        "finish",
    ]);
    assert_eq!(output.matches("###").count(), 2);
    assert!(output.find("/one").unwrap() < output.find("/three").unwrap());
    assert!(!output.contains("/two"));

    let output = f.ok(&[
        "send",
        "--replay",
        "names.http",
        "--http-file",
        "--select-name",
        "finish",
        "--select-name",
        "Login",
        "--select-name",
        "login",
        "--select",
        "1-2,2",
    ]);
    assert_eq!(output.matches("###").count(), 3);
    assert!(output.find("/one").unwrap() < output.find("/two").unwrap());
    assert!(output.find("/two").unwrap() < output.find("/three").unwrap());

    f.write(
        "duplicate.http",
        "### a\nGET https://example.test/1\n### b\n# @name a\nGET https://example.test/2",
    );
    for name in ["a", "missing"] {
        let output = f.run(&[
            "send",
            "--replay",
            "duplicate.http",
            "--select",
            "1",
            "--select-name",
            name,
            "--http-file",
        ]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn environment_files_are_opt_in() {
    let f = Fixture::new();
    f.write(
        "requests.http",
        "@base = https://example.test\nGET {{base}}/items",
    );
    f.write("http-client.env.json", "not JSON");
    f.write("http-client.private.env.json", "not JSON");
    let args = ["send", "--replay", "requests.http", "--http-file"];
    assert!(f.ok(&args).contains("example.test/items"));
    let mut args = args.to_vec();
    args.extend(["--http-env", "dev"]);
    assert!(!f.run(&args).status.success());
}

#[test]
fn explicit_environments_replace_discovery_and_merge_in_order() {
    let f = Fixture::new();
    fs::create_dir(f.0.join("requests")).unwrap();
    f.write("requests/books.http", "GET https://{{host}}/books/{{id}}");
    f.write("requests/http-client.private.env.json", "invalid");
    f.write("common.json", r#"{"dev":{"host":"one.test","id":13}}"#);
    f.write("override.json", r#"{"dev":{"host":"two.test"}}"#);

    let mut args = vec![
        "send",
        "--replay",
        "requests/books.http",
        "--http-file",
        "--http-env-file",
        "common.json",
    ];
    assert!(!f.run(&args).status.success());
    args.extend(["--http-env", "dev"]);
    assert!(f.ok(&args).contains("one.test/books/13"));
    let absolute = f.0.join("override.json");
    args.extend(["--http-env-file", absolute.to_str().unwrap()]);
    assert!(f.ok(&args).contains("two.test/books/13"));
    args.extend(["--http-var", "host=three.test"]);
    assert!(f.ok(&args).contains("three.test/books/13"));
    args.extend(["--http-env-file", "missing.json"]);
    assert!(!f.run(&args).status.success());
}

#[test]
fn body_file_permissions_are_independent() {
    let f = Fixture::new();
    f.write("payload.txt", "literal text");
    f.write("read.http", "POST https://example.test/\n\n< payload.txt");
    let base = ["send", "--replay", "read.http", "--http-file"];
    let mut args = base.to_vec();
    for write in [false, true] {
        if write {
            args.extend(["--http-write-body-files", "-o", "copy.http"]);
        }
        let output = f.run(&args);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("--http-read-body-files"));
        assert!(!f.0.join("copy.http").exists());
    }
    let mut read = base.to_vec();
    read.push("--http-read-body-files");
    let inline = f.ok(&read);
    assert!(inline.contains("\n\nliteral text\n"));
    assert!(!inline.contains("< payload.txt"));

    args.push("--http-read-body-files");
    f.ok(&args);
    assert_eq!(
        fs::read_to_string(f.0.join("copy.1.bin")).unwrap(),
        "literal text"
    );
    let doc = fs::read_to_string(f.0.join("copy.http")).unwrap();
    assert!(doc.contains("< copy.1.bin"));
}

#[test]
fn offline_har_conversion_preserves_missing_headers_and_reports_all_failures() {
    let f = Fixture::new();
    let mut doc: serde_json::Value =
        serde_json::from_slice(include_bytes!("fixtures/example.har")).unwrap();
    let first = &mut doc["log"]["entries"][0]["request"];
    first["headers"] = serde_json::json!([{"name":"X-Tag", "value":"original"}]);
    doc["log"]["entries"][1]["request"]["url"] = "wss://example.test/".into();
    doc["log"]["entries"][2]["request"]["bodySize"] = 100000.into();
    f.write("archive.json", doc.to_string());
    let args = ["send", "--replay", "archive.json", "--http-file"];
    let result = f.run(&args);
    assert!(!result.status.success());
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(
        error.contains(r#"entry="2""#) && error.contains(r#"entry="3""#),
        "{error}"
    );
    let mut args = args.to_vec();
    args.extend(["--select", "1"]);
    let text = f.ok(&args).to_ascii_lowercase();
    assert!(text.contains("x-tag: original"));
    assert!(!text.contains("user-agent:"));
    assert!(!text.contains("host:"));
}

#[test]
fn replay_errors_identify_the_invalid_option_or_environment() {
    let f = Fixture::new();
    f.write("one.http", "GET https://example.test/");
    f.write("broken.json", r#"{"dev":42}"#);
    for (options, expected) in [
        (
            &["--select-name", "oops"][..],
            &["unknown request name", "oops"][..],
        ),
        (&["--select", "abc"], &["--select", "abc"]),
        (&["--select", "3"], &["available", "requested"]),
        (
            &["--http-env", "dev", "--http-env-file", "broken.json"],
            &["environment object", "broken.json"],
        ),
    ] {
        let mut args = vec!["send", "--replay", "one.http", "--http-file"];
        args.extend_from_slice(options);
        let output = f.run(&args);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(expected.iter().all(|s| error.contains(s)), "{error}");
        assert!(!error.contains("Option is None"), "{error}");
    }
}
