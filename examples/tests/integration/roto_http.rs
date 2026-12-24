#[test]
fn roto_http() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_roto_http"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("/ 200 edge Hello from rama!"));
    assert!(out.contains("/internal/status 403 -"));
}
