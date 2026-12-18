//! Client h2 example with `example.com` as target server,
//! example in sync with `hyperium/h2`.
//!
//! # Run the example
//!
//! ```sh
//! cargo run -p rama-http-core --example h2_example
//! ```
//!
//! # Expected output
//!
//! One h2 `GET https://example.com/` over TLS, logging the response body chunks it receives.

#![expect(
    clippy::unwrap_used,
    reason = "example sync'd with upstream `hyperium/h2`: panic-on-error is the standard pattern for runnable examples"
)]

use rama_core::ServiceInput;
use rama_core::telemetry::tracing;
use rama_error::BoxError;
use rama_http_core::h2::client;
use rama_http_types::{Method, Request};

use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{RootCertStore, pki_types::ServerName};

use std::net::ToSocketAddrs;

const ALPN_H2: &str = "h2";

#[tokio::main]
#[tracing_test::traced_test]
pub async fn main() -> Result<(), BoxError> {
    let tls_client_config = std::sync::Arc::new({
        let root_store = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[expect(
            deprecated,
            reason = "the ring backend has no post-quantum key exchange"
        )]
        let provider = tokio_rustls::rustls::crypto::ring::default_provider();
        let mut c = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        c.alpn_protocols.push(ALPN_H2.as_bytes().to_owned());
        c
    });

    // Sync DNS resolution.
    let addr = "example.com:443".to_socket_addrs().unwrap().next().unwrap();

    tracing::info!("ADDR: {addr:?}");

    let tcp = TcpStream::connect(&addr).await?;
    let dns_name = ServerName::try_from("example.com").unwrap();
    let connector = TlsConnector::from(tls_client_config);
    let res = connector.connect(dns_name, tcp).await;
    let tls = res.unwrap();
    let tls = ServiceInput::new(tls);
    {
        let (_, session) = tls.input.get_ref();
        let negotiated_protocol = session.alpn_protocol();
        assert_eq!(Some(ALPN_H2.as_bytes()), negotiated_protocol);
    }

    tracing::info!("Starting client handshake");
    let (mut client, h2) = client::handshake(tls).await?;

    tracing::info!("building request");
    let request = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/")
        .body(())
        .unwrap();

    tracing::info!("sending request");
    let (response, other) = client.send_request(request, true).unwrap();

    tokio::spawn(async move {
        if let Err(e) = h2.await {
            tracing::info!("GOT ERR={e:?}");
        }
    });

    tracing::info!("waiting on response : {other:?}");
    let (_, mut body) = response.await?.into_parts();
    tracing::info!("processing body");
    while let Some(chunk) = body.data().await {
        tracing::info!("RX: {:?}", chunk?);
    }
    Ok(())
}
