#![cfg(feature = "disk-cache")]

use rama_js::JsErrorKind;

#[test]
fn disk_cache_must_be_selected_before_plain_initialization()
-> Result<(), Box<dyn std::error::Error>> {
    crate::runtime_builder()
        .without_loop_iteration_limit()
        .warm_up()?;

    let root = rama_utils::fs::tempdir()?;
    let error = crate::runtime_builder()
        .warm_up_with_disk_cache(root.path(), "compiled")
        .unwrap_err();
    assert_eq!(error.kind(), JsErrorKind::Setup);
    assert!(error.message().contains("already initialized"));
    assert_eq!(
        crate::runtime_builder()
            .without_loop_iteration_limit()
            .warm_up_with_disk_cache(root.path(), "compiled")
            .unwrap_err()
            .kind(),
        JsErrorKind::Setup
    );
    Ok(())
}
