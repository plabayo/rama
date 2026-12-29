//! Compose a Roto middleware layer and endpoint without a network listener.
//!
//! `cargo run -p rama-examples --features roto --bin roto_http`

#![expect(clippy::print_stdout, reason = "example response output")]

use rama::{
    Layer, Service,
    error::BoxError,
    http::{Body, BodyExtractExt, Request, roto},
    roto::Library,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), BoxError> {
    let service = tokio::task::spawn_blocking(|| {
        let mut library = Library::default();
        roto::register_handlers(&mut library)?;
        let mut program = rama::roto::include_roto!(library, "roto_http.roto")?;
        let endpoint = roto::endpoint(&mut program)?;
        let layer = roto::RotoLayer::from_program(&mut program)?;
        Ok::<_, BoxError>(layer.into_layer(endpoint))
    })
    .await??;

    for path in ["/", "/internal/status"] {
        let request = Request::builder().uri(path).body(Body::empty())?;
        let response = service.serve(request).await?;
        let status = response.status().as_u16();
        let origin = response
            .headers()
            .get("x-origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("-")
            .to_owned();
        let text = response.try_into_string().await?;
        println!("{path} {status} {origin} {text}");
    }
    Ok(())
}
