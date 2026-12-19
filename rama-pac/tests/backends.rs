#![cfg(any(
    feature = "js-interpreter",
    all(feature = "js-cranelift", not(target_os = "ios"))
))]

#[path = "support/representative.rs"]
mod representative;

#[cfg(feature = "js-interpreter")]
#[tokio::test]
async fn explicit_interpreter_resolves_representative_pac() {
    check_backend(rama_js::JsBackend::Interpreter).await;
}

#[cfg(all(feature = "js-cranelift", not(target_os = "ios")))]
#[tokio::test]
async fn explicit_cranelift_resolves_representative_pac() {
    check_backend(rama_js::JsBackend::Cranelift).await;
}

#[expect(
    clippy::unwrap_used,
    reason = "test setup and evaluations must succeed"
)]
async fn check_backend(backend: rama_js::JsBackend) {
    let (mut runtime, budget) = rama_pac::PacEnv::default()
        .register(rama_js::JsRuntime::builder())
        .unwrap()
        .with_backend(backend)
        .build()
        .unwrap();
    budget.arm();
    assert_eq!(
        runtime
            .eval("dnsDomainIs('www.example.com', '.example.com')")
            .unwrap()
            .as_bool(),
        Some(true)
    );

    let resolver = rama_pac::PacResolver::builder()
        .with_backend(backend)
        .build_static(representative::SCRIPT)
        .unwrap();
    for (url, expected) in representative::CASES {
        assert_eq!(
            resolver
                .find_proxy(&url.parse().unwrap())
                .await
                .unwrap()
                .to_string(),
            expected
        );
    }
}
