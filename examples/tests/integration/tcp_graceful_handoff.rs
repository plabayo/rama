#[test]
#[ignore = "spawns example processes"]
fn tcp_graceful_handoff() {
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_tcp_graceful_handoff"))
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let out = String::from_utf8_lossy(&result.stdout);
    assert!(out.contains("failed successor left generation 1 accepting"));
    assert!(
        out.contains("existing connection drained on generation 1, new connection on generation 2")
    );
}
