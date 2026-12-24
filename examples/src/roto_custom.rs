//! Expose a Rust service, middleware and a helper function to a Roto script.
//!
//! `cargo run -p rama-examples --features roto --bin roto_custom`

#![expect(clippy::print_stdout, reason = "example response output")]

use rama::{
    Service,
    error::BoxError,
    http::{
        Body, BodyExtractExt, HeaderValue, Request,
        roto::{Endpoint, HttpLayer, HttpService},
        service::web::response::IntoResponse as _,
    },
    layer::layer_fn,
    roto::Object,
    service::service_fn,
};

fn application() -> Result<Endpoint, BoxError> {
    // Extend the enabled Rama bindings with our own app namespace.
    let mut library = rama::roto::library()?;

    rama::roto::module!(library, app, "Application helpers", {
        /// Format a greeting for a visitor.
        fn welcome(name: String) -> String {
            format!("Welcome, {}!", name.trim())
        }

        /// Report that this process is serving requests.
        fn health() -> Object<HttpService> {
            HttpService::native(service_fn(async |_: Request| Ok("ok".into_response())))
        }

        /// Add the application identity to each response.
        fn identify() -> Object<HttpLayer> {
            HttpLayer::native(layer_fn(|inner: Endpoint| {
                service_fn(move |request: Request| {
                    let inner = inner.clone();
                    async move {
                        let mut response = inner.serve(request).await?;
                        response
                            .headers_mut()
                            .insert("x-app", HeaderValue::from_static("greetings"));
                        Ok(response)
                    }
                })
            }))
        }
    })?;

    let mut program = rama::roto::include_roto!(library, "roto_custom.roto")?;
    program
        .call::<Object<HttpService>>("application")?
        .resolve(&mut program)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), BoxError> {
    let service = tokio::task::spawn_blocking(application).await??;

    for path in ["/?name=Ada", "/", "/health"] {
        let request = Request::builder().uri(path).body(Body::empty())?;
        let response = service.serve(request).await?;
        let app = response.headers()["x-app"].to_str()?.to_owned();
        let body = response.try_into_string().await?;
        println!("{app} — {body}");
    }

    Ok(())
}
