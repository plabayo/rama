//! Exercise the CLI with a local archive independent of embedded profiles.
use super::utils;
use rama::{
    http::{Method, Version},
    ua::{UserAgent, profile::model::identity::ProfileKey},
    utils::fs::tempdir,
};

#[path = "../fixtures/captured.rs"]
mod fixture;

#[tokio::test]
#[ignore = "spawns rama processes"]
async fn send_renders_app_identity_from_a_custom_archive() {
    utils::init_tracing();
    let directory = tempdir().unwrap();
    let path = directory.path().join("native.json");
    let mut profile = ProfileKey::from_user_agent(&UserAgent::new("Recorded/1"));
    let pattern = "{name}/{version} ({package}; build {build})";
    profile
        .app_templates
        .push(Box::<str>::from(pattern).try_into().unwrap());
    std::fs::write(
        &path,
        fixture::captured_archive(
            &profile,
            Box::default(),
            Version::HTTP_11,
            None,
            Method::GET,
        ),
    )
    .unwrap();

    let (ok, summary, stderr) = utils::RamaService::run_capture_isolated(
        &["ua", "view", "--summary", path.to_str().unwrap()],
        None,
    )
    .unwrap();
    assert!(ok && summary.contains(pattern), "{summary} {stderr}");

    let server = utils::RamaService::serve_echo(0, utils::EchoMode::Http);
    let uri = format!("http://127.0.0.1:{}/", server.port());
    let emulate = format!("--emulate={}", path.display());
    for (extra, expected) in [
        (&[][..], "Reader/2.1 (Reader; build 2.1)"),
        (
            &[
                "--emulate-app-package",
                "org.example.reader",
                "--emulate-app-build",
                "42",
            ],
            "Reader/2.1 (org.example.reader; build 42)",
        ),
    ] {
        let mut args = vec![
            "send",
            "--fail",
            "--max-time",
            "10",
            "--http1.1",
            &emulate,
            "--emulate-app-name",
            "Reader",
            "--emulate-app-version",
            "2.1",
        ];
        args.extend_from_slice(extra);
        args.push(&uri);
        let (ok, stdout, stderr) =
            utils::RamaService::run_capture_isolated(&args, Some("127.0.0.1")).unwrap();
        assert!(ok, "{stdout} {stderr}");
        let echo: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        let headers = echo["http"]["headers"].as_array().unwrap();
        let agents: Vec<_> = headers
            .iter()
            .filter(|pair| pair[0].as_str().unwrap().eq_ignore_ascii_case("user-agent"))
            .map(|pair| pair[1].as_str().unwrap())
            .collect();
        assert_eq!(agents, [expected]);
    }
}
