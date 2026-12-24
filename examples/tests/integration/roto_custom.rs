#[test]
fn roto_custom() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_roto_custom"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let out = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            "greetings — Welcome, Ada!",
            "greetings — Welcome, visitor!",
            "greetings — ok",
        ]
    );
}
