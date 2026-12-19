#![cfg(all(feature = "cranelift", not(target_os = "ios")))]

fn runtime_builder() -> rama_js::JsRuntimeBuilder {
    rama_js::JsRuntime::builder().with_backend(rama_js::JsBackend::Cranelift)
}

#[path = "suites/runtime.rs"]
mod runtime;

#[path = "suites/containment.rs"]
mod containment;

#[path = "suites/worker.rs"]
mod worker;
