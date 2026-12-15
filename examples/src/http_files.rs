//! Resolve one request from a collection and write it to standard output.
//! Run with cargo run -p rama-examples --features http-full --bin http_files
//! The output is a POST with a JSON body. The credential stays local.
//! No network, filesystem payload access or environment lookup is needed.

use rama::{
    error::{BoxError, BoxErrorExt as _},
    http::convert::http_file::{Encoder, HttpFile, Payload},
};

fn main() -> Result<(), BoxError> {
    let file = HttpFile::parse(include_str!("../assets/requests.http"))?;
    let add = file.named("add")?;
    let request = file.resolve(add, |key| match key {
        "base" => Some("https://library.example.org".into()),
        "token" => Some("demo-secret".into()),
        _ => None,
    })?;

    // Operate on ordinary Rama request parts. Only allow inline bodies here.
    let (parts, payload) = request.into_parts();
    let Payload::Inline(body) = payload else {
        return Err(BoxError::from_static_str("expected an inline book"));
    };
    Encoder::new(std::io::stdout().lock()).write_request(&parts, body.as_bytes())?;
    Ok(())
}
