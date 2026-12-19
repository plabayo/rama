#![cfg(all(feature = "interpreter", feature = "cranelift", not(target_os = "ios")))]

// A separate process keeps this cold startup independent of backends.rs,
// which selects a process-wide disk cache before creating its first runtime.
use rama_js::{JsBackend, JsRuntime};

#[test]
fn warming_cranelift_keeps_live_interpreted_state() {
    let warmup = std::thread::spawn(|| {
        JsRuntime::builder()
            .with_backend(JsBackend::Cranelift)
            .warm_up()
    });
    let mut early = JsRuntime::builder()
        .with_backend(JsBackend::Interpreter)
        .build()
        .unwrap();
    early
        .exec("let counter = 0; function next() { return ++counter; }")
        .unwrap();
    assert_eq!(early.eval("next()").unwrap().as_f64(), Some(1.));
    warmup.join().unwrap().unwrap();
    let mut optimized = JsRuntime::builder()
        .with_backend(JsBackend::Cranelift)
        .build()
        .unwrap();
    assert!(!optimized.has_global_fn("next").unwrap());
    assert_eq!(early.eval("next()").unwrap().as_f64(), Some(2.));
}
