#![cfg(all(feature = "js-cranelift", not(target_os = "ios")))]

fn runtime_builder() -> rama_js::JsRuntimeBuilder {
    rama_js::JsRuntime::builder().with_backend(rama_js::JsBackend::Cranelift)
}

fn resolver_builder() -> rama_pac::PacResolverBuilder {
    rama_pac::PacResolver::builder().with_runtime(runtime_builder().without_loop_iteration_limit())
}

#[path = "suites/env.rs"]
mod env;
#[path = "suites/hostile.rs"]
mod hostile;
#[cfg(feature = "http")]
#[path = "suites/layer.rs"]
mod layer;
#[path = "suites/resolver.rs"]
mod resolver;
#[path = "suites/representative.rs"]
mod routes;
