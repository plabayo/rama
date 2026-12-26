//! Low-level Rustls MITM example kept to demonstrate manual TLS termination.
//!
//! This example intentionally uses the split/lazy upgrade path as a Rustls
//! compatibility demonstration. The CONNECT authority is already known, so
//! laziness is not required for target selection. Rama does not yet provide a
//! paired Rustls ingress/egress `TlsMitmRelay` that can carry a socket
//! established during CONNECT through both TLS sides. This example therefore
//! acknowledges CONNECT first, terminates ingress TLS, and lets
//! [`EasyHttpWebClient`] connect from each decrypted HTTP request.
//!
//! Consequently, a successful CONNECT response here does not prove egress
//! reachability, and later requests are not guaranteed to use one connection
//! established for the CONNECT target. Prefer `http_mitm_proxy_boring` as the
//! starting point for a new MITM proxy: it uses the Relay/Peek stack and keeps
//! one egress connection from the proxy handshake through the application
//! relay.
//!
//! Ingress is HTTP/1.1 and HTTP/2 over TCP. A client that tunnels through CONNECT cannot
//! carry HTTP/3 to its target, so nothing here speaks QUIC. See `quic_h3_mitm_proxy` for
//! HTTP/3 interception, and `masque_connect_udp_proxy` for
//! CONNECT-UDP served next to CONNECT. The manual termination shown here stays specific
//! to TCP; the Relay/Peek design of `http_mitm_proxy_boring` is the one that carries over.
//!
//! Note that this MITM proxy is not production ready, and is only meant
//! to show you how one might start. You might want to address the following:
//!
//! - Load in your tls mitm cert/key pair from file or ACME
//! - Make sure your clients trust the MITM cert
//! - Do not enforce the Application protocol and instead convert requests when needed,
//!   e.g. in this example we _always_ map the protocol between two ends,
//!   even though it might be better to be able to map bidirectionaly between http versions
//! - ... and much more
//!
//! This manual variant works for basic usage, but is not the recommended proxy
//! architecture and should not be copied merely to add Rustls termination.
//!
//! It combines concepts that can seen in action separately in the following examples:
//!
//! - [`http_connect_proxy`](./http_connect_proxy.rs);
//! - [`tls_rustls_termination`](./tls_rustls_termination.rs);
//!
//! # Run the example
//!
//! ```sh
//! cargo run -p rama-examples --bin http_mitm_proxy_rustls --features=http-full,rustls,aws-lc
//! ```
//!
//! or if you prefer ring instead:
//!
//! ```sh
//! cargo run -p rama-examples --bin http_mitm_proxy_rustls --features=http-full,rustls,ring
//! ```
//!
//! # Expected output
//!
//! The server will start and listen on `:12019`. You can use `curl` to interact with the service:
//!
//! ```sh
//! curl -v -x http://127.0.0.1:12019 --proxy-user 'john:secret' http://www.example.com/
//! curl -k -v -x http://127.0.0.1:12019 --proxy-user 'john:secret' https://www.example.com/
//! ```

// Tracing the proxy's HTTP/2 stream exceeds beta's default trait depth.
#![recursion_limit = "256"]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "example/test/bench: panic-on-error and print-for-output are the standard patterns for demos and harnesses"
)]

use rama::{
    Layer, Service,
    error::{BoxError, ErrorContext},
    extensions::{Extension, ExtensionsRef},
    graceful::{Scope, WeakScope},
    http::{
        Body, BodyLimitLayer, Request, Response, StatusCode, Version,
        client::{EasyHttpWebClient, ProxyConnector},
        layer::{
            compression::{CompressionLayer, MirrorDecompressed},
            decompression::DecompressionLayer,
            map_response_body::MapResponseBodyLayer,
            proxy_auth::ProxyAuthLayer,
            remove_header::{RemoveRequestHeaderLayer, RemoveResponseHeaderLayer},
            required_header::AddRequiredRequestHeadersLayer,
            trace::TraceLayer,
            upgrade::{LazyHttpProxyConnectReplyService, UpgradeLayer, Upgraded},
        },
        matcher::MethodMatcher,
        server::HttpServer,
    },
    layer::{AddInputExtensionLayer, ConsumeErrLayer},
    net::user::credentials::basic,
    service::service_fn,
    tcp::server::TcpListener,
    telemetry::tracing::{
        self,
        level_filters::LevelFilter,
        subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt},
    },
    tls::KeyLogIntent,
    tls::client::{ServerVerifyMode, TlsClientConfig},
    tls::rustls::server::TlsAcceptorLayer,
    tls::server::{GeneratedServerAuthConfig, TlsServerConfig},
    utils::octets::mib,
};

use std::{convert::Infallible, sync::Arc, time::Duration};

#[derive(Debug, Clone, Extension)]
struct State {
    mitm_tls_service_data: TlsServerConfig,
    scope: WeakScope,
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    tracing::subscriber::registry()
        .with(fmt::layer())
        .with(
            EnvFilter::builder()
                .with_default_directive(LevelFilter::INFO.into())
                .from_env_lossy(),
        )
        .init();

    let mitm_tls_service_data = new_mitm_tls_service_data();

    let scope = Scope::new()
        .with_default_signal()
        .with_grace(Duration::from_secs(30));

    let weak_scope = scope.clone_weak();
    let state = State {
        mitm_tls_service_data,
        scope: weak_scope.clone(),
    };

    scope.spawn_task(async move {
        let tcp_service = TcpListener::build(weak_scope.clone())
            .bind_address("127.0.0.1:12019")
            .await
            .expect("bind tcp proxy to 127.0.0.1:12019");

        let http_mitm_service = new_http_mitm_proxy();
        let http_service = HttpServer::auto(weak_scope.clone()).service(Arc::new(
            (
                TraceLayer::new_for_http(),
                ConsumeErrLayer::default(),
                // See [`ProxyAuthLayer::with_labels`] for more information,
                // e.g. can also be used to extract upstream proxy filters
                ProxyAuthLayer::new(basic!("john", "secret")),
                // Rustls compatibility path: no paired Rustls relay can consume
                // a pre-established egress socket yet. The handler terminates
                // ingress TLS; EasyHttpWebClient connects after decryption.
                UpgradeLayer::new_with_services(
                    weak_scope,
                    MethodMatcher::CONNECT,
                    LazyHttpProxyConnectReplyService::new(),
                    service_fn(http_connect_proxy),
                ),
            )
                .into_layer(http_mitm_service),
        ));

        tcp_service
            .serve(
                (
                    AddInputExtensionLayer::new(state),
                    // protect the http proxy from too large bodies, both from request and response end
                    BodyLimitLayer::symmetric(mib(2)),
                )
                    .into_layer(http_service),
            )
            .await;
    });

    scope.join().await.context("graceful shutdown")?;

    Ok(())
}

async fn http_connect_proxy(upgraded: Upgraded) -> Result<(), BoxError> {
    let http_service = new_http_mitm_proxy();

    let state = upgraded.extensions().get_ref::<State>().unwrap();

    let scope = state.scope.clone();
    let http_transport_service = HttpServer::auto(scope).service(http_service);

    let https_service = TlsAcceptorLayer::new(state.mitm_tls_service_data.clone())
        .with_store_client_hello(true)
        .into_layer(http_transport_service);

    // The upgrade handler may return an error: it is routed to the
    // `UpgradeLayer`'s error sink (tracing at DEBUG by default) instead of
    // being coerced to `Infallible` with `.expect(..)`.
    https_service.serve(upgraded).await?;

    Ok(())
}

fn new_http_mitm_proxy() -> impl Service<Request, Output = Response, Error = Infallible> + Clone {
    Arc::new(
        (
            RemoveRequestHeaderLayer::hop_by_hop(),
            MapResponseBodyLayer::new_boxed_streaming_body(),
            TraceLayer::new_for_http(),
            ConsumeErrLayer::default(),
            // A MITM proxy relays whatever `Accept-Encoding` the client sends; it must not turn an
            // unsatisfiable negotiation into its own 406, so opt out of that enforcement.
            CompressionLayer::new()
                .with_compress_predicate(MirrorDecompressed::new())
                .with_enforce_not_acceptable(false),
            AddRequiredRequestHeadersLayer::new(),
            RemoveResponseHeaderLayer::hop_by_hop(),
        )
            .into_layer(service_fn(http_mitm_proxy)),
    )
}

async fn http_mitm_proxy(req: Request) -> Result<Response, Infallible> {
    // This function will receive all requests going through this proxy,
    // be it sent via HTTP or HTTPS, both are equally visible. Hence... MITM

    // NOTE: use a custom connector (layers) in case you wish to add custom features,
    // such as upstream proxies or other configurations
    let tls_config = TlsClientConfig::default_http().with_server_verify(ServerVerifyMode::Disable);

    let state = req.extensions().get_ref::<State>().unwrap();
    let scope = state.scope.clone();

    let client = EasyHttpWebClient::connector_builder(scope.clone())
        .with_default_tcp_connector()
        .with_default_dns_connector()
        .with_proxy_support(
            ProxyConnector::default_with_scope(scope.clone())
                .with_isolate_forward_proxy_auth_error(true),
        )
        .with_tls_support_using_rustls_and_default_http_version(tls_config, Version::HTTP_11)
        .with_default_http_connector()
        .without_connection_pool()
        .build_client();

    let client = (
        MapResponseBodyLayer::new_boxed_streaming_body(),
        // A MITM proxy decodes the upstream body to (potentially) inspect/rewrite it; a truncated
        // upstream response should end the client stream cleanly rather than surface a decode error.
        DecompressionLayer::new()
            .with_insert_accept_encoding_header(false)
            .with_tolerate_decode_errors(true),
    )
        .into_layer(client);

    match client.serve(req).await {
        Ok(resp) => Ok(resp),
        Err(err) => {
            tracing::error!("error in client request: {err:?}");
            Ok(Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::empty())
                .unwrap())
        }
    }
}

// NOTE: for a production service you ideally use
// an issued TLS cert (if possible via ACME). Or at the very least
// load it in from memory/file, so that your clients can install the certificate for trust.
fn new_mitm_tls_service_data() -> TlsServerConfig {
    TlsServerConfig::new()
        .try_with_generated_server_auth(GeneratedServerAuthConfig::default())
        .expect("self-signed")
        .with_alpn_http_auto()
        .with_keylog(KeyLogIntent::Environment)
}
