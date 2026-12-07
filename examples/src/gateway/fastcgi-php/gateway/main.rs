//! HTTPS reverse proxy that terminates TLS and forwards every request to a
//! PHP-FPM backend over FastCGI (TCP).
//!
//! Layout:
//!
//! ```text
//!   curl ──HTTPS──► rama (this example, self-signed TLS) ──FastCGI/TCP──► php-fpm ──► app.php
//! ```
//!
//! See `examples/src/gateway/fastcgi-php/gateway/run.sh` for a complete
//! end-to-end script that boots php-fpm, runs this binary, and asserts the
//! round-trip with curl + jq.
//!
//! # Run
//!
//! ```sh
//! ./examples/src/gateway/fastcgi-php/gateway/run.sh
//! ```
//!
//! Configuration is supplied via two environment variables:
//!
//! - `RAMA_FASTCGI_PHP_LISTEN` — the HTTPS listen address (default `127.0.0.1:12443`).
//! - `RAMA_FASTCGI_PHP_BACKEND` — TCP `host:port` of php-fpm (default `127.0.0.1:9000`).
//! - `RAMA_FASTCGI_PHP_SCRIPT_FILENAME` — absolute path of `app.php` (required;
//!   php-fpm refuses without it).
//! - `RAMA_FASTCGI_PHP_DOCUMENT_ROOT` — directory containing the front
//!   controller (defaults to the parent dir of `SCRIPT_FILENAME`).

#![expect(
    clippy::expect_used,
    reason = "examples: panic-on-error is the standard pattern"
)]

use std::{convert::Infallible, sync::Arc, time::Duration};

use tokio::io::{AsyncRead, AsyncWrite};

use rama::{
    Service,
    error::{BoxError, error_chain},
    gateway::fastcgi::{ClientError, FastCgiClientRequest, FastCgiHttpClient, FastCgiTcpConnector},
    graceful::Scope,
    http::{
        Request, Response, StatusCode, layer::trace::TraceLayer, server::HttpServer,
        service::web::response::IntoResponse,
    },
    layer::Layer,
    net::{
        address::{HostWithPort, SocketAddress},
        client::EstablishedClientConnection,
    },
    tcp::server::TcpListener,
    telemetry::tracing::{
        self,
        level_filters::LevelFilter,
        subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt},
    },
    tls::rustls::server::TlsAcceptorLayer,
    tls::server::{GeneratedServerAuthConfig, TlsServerConfig},
};

#[tokio::main]
async fn main() {
    tracing::subscriber::registry()
        .with(fmt::layer())
        .with(
            EnvFilter::builder()
                .with_default_directive(LevelFilter::INFO.into())
                .from_env_lossy(),
        )
        .init();

    let listen: SocketAddress = std::env::var("RAMA_FASTCGI_PHP_LISTEN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| SocketAddress::local_ipv4(12443));

    let backend: HostWithPort = std::env::var("RAMA_FASTCGI_PHP_BACKEND")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| HostWithPort::local_ipv4(9000));

    let script_filename = std::env::var("RAMA_FASTCGI_PHP_SCRIPT_FILENAME")
        .expect("RAMA_FASTCGI_PHP_SCRIPT_FILENAME must point to the PHP front controller");
    let document_root = std::env::var("RAMA_FASTCGI_PHP_DOCUMENT_ROOT").unwrap_or_else(|_| {
        std::path::Path::new(&script_filename)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or(".")
            .to_owned()
    });

    let scope = Scope::new()
        .with_default_signal()
        .with_grace(Duration::from_secs(30));
    let weak_scope = scope.clone_weak();

    // ── TLS terminator (rustls + self-signed, HTTP/1.1 + HTTP/2) ─────────
    let tls_data = TlsServerConfig::new()
        .try_with_generated_server_auth(GeneratedServerAuthConfig::default())
        .expect("self-signed")
        .with_alpn_http_auto();

    // ── FastCGI client: HTTP → CGI env (+SCRIPT_FILENAME) → php-fpm ──────
    // `FastCgiTcpConnector::php_fpm` opens a TCP connection to the backend
    // and stages the two CGI params php-fpm requires (`SCRIPT_FILENAME` and
    // `DOCUMENT_ROOT`) — no custom connector wrapper needed.
    let connector = FastCgiTcpConnector::php_fpm(backend.clone(), &script_filename)
        .with_document_root(&document_root);
    let fastcgi_client = Arc::new(FastCgiHttpClient::new(connector));

    let app_service = GatewayService {
        client: fastcgi_client,
    };

    let http_server = HttpServer::auto(weak_scope.clone())
        .service(TraceLayer::new_for_http().into_layer(app_service));

    let tcp = TcpListener::bind_address(listen, weak_scope.clone())
        .await
        .expect("bind https listener");
    tracing::info!(
        backend = %backend,
        "rama-fastcgi-php gateway listening (HTTPS) on https://{listen}"
    );

    scope.spawn_task(tcp.serve(TlsAcceptorLayer::new(tls_data).into_layer(http_server)));

    scope.join().await.expect("graceful shutdown");
}

/// HTTP service: forward to php-fpm via FastCGI, surfacing protocol-level
/// errors as a 502.
struct GatewayService<S> {
    client: Arc<FastCgiHttpClient<S>>,
}

impl<S> Clone for GatewayService<S> {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
        }
    }
}

impl<S, IO> Service<Request> for GatewayService<S>
where
    S: Service<
            FastCgiClientRequest,
            Output = EstablishedClientConnection<IO, FastCgiClientRequest>,
            Error: Into<BoxError>,
        >,
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        match self.client.serve(req).await {
            Ok(resp) => Ok(resp),
            Err(err) => {
                tracing::error!(?err, "fastcgi backend error");
                let status = if error_chain(err.as_ref())
                    .find_map(|error| error.downcast_ref::<ClientError>())
                    .is_some_and(ClientError::is_overloaded)
                {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::BAD_GATEWAY
                };
                Ok((status, "FastCGI backend error\n").into_response())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use rama::{
        error::BoxErrorExt as _,
        futures::poll,
        gateway::fastcgi::{
            ClientOptions, FastCgiHttpService, FastCgiResponse, FastCgiServer,
            client::send_on_with_options,
            proto::{BeginRequestBody, EndRequestBody, RecordHeader, RecordType},
        },
        http::Body,
        service::service_fn,
    };
    use std::{error::Error as _, io, time::Duration};
    use tokio::{
        io::{DuplexStream, duplex},
        join,
        time::{Instant, sleep, timeout},
    };

    fn gateway(
        conn: DuplexStream,
        options: ClientOptions,
    ) -> impl Service<Request, Output = Response, Error = Infallible> {
        let conn = Mutex::new(Some(conn));
        let client = FastCgiHttpClient::new(service_fn(move |input: FastCgiClientRequest| {
            let conn = conn.lock().take().unwrap();
            async move { Ok::<_, Infallible>(EstablishedClientConnection { input, conn }) }
        }))
        .with_options(options);
        GatewayService {
            client: Arc::new(client),
        }
    }

    fn request() -> Request {
        Request::builder()
            .uri("http://localhost/")
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn kept_alive_upload_times_out_after_early_end_request() {
        let (mut conn, mut peer) = duplex(128);
        let options = ClientOptions::default().with_read_timeout(Duration::from_secs(1));
        let write_timeout = options.write_timeout.unwrap();
        let request = FastCgiClientRequest::new(vec![]).with_stdin(vec![b'x'; 512]);
        let mut exchange = Box::pin(send_on_with_options(&mut conn, 1, request, true, &options));

        let started = Instant::now();
        assert!(poll!(&mut exchange).is_pending());
        let begin = RecordHeader::read_from(&mut peer).await.unwrap();
        assert_eq!(begin.record_type, RecordType::BeginRequest);
        assert!(
            BeginRequestBody::read_from(&mut peer)
                .await
                .unwrap()
                .keep_conn
        );
        let params = RecordHeader::read_from(&mut peer).await.unwrap();
        assert_eq!(params.record_type, RecordType::Params);
        assert_eq!(params.content_length, 0);
        let stdin = RecordHeader::read_from(&mut peer).await.unwrap();
        assert_eq!(stdin.record_type, RecordType::Stdin);
        assert_eq!(stdin.content_length, 512);

        RecordHeader::new(RecordType::EndRequest, 1, 8)
            .write_to(&mut peer)
            .await
            .unwrap();
        EndRequestBody {
            app_status: 7,
            ..EndRequestBody::success()
        }
        .write_to(&mut peer)
        .await
        .unwrap();

        let error = timeout(write_timeout + Duration::from_secs(1), exchange)
            .await
            .unwrap()
            .unwrap_err();
        assert!(started.elapsed() >= write_timeout);
        assert_eq!(error.app_status(), None);
        assert_eq!(
            error
                .source()
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(error.to_string().contains("discard"));
    }

    #[tokio::test]
    async fn gateway_maps_application_failure_to_bad_gateway() {
        let (conn, backend) = duplex(1024);
        let gateway = gateway(conn, ClientOptions::default());
        let server = FastCgiServer::new(FastCgiHttpService::new(service_fn(|| async {
            Err::<Response, _>(BoxError::from_static_str("handler failed"))
        })));
        let (backend_result, response) =
            join!(server.serve_connection(backend), gateway.serve(request()));
        backend_result.unwrap_err();
        assert_eq!(response.unwrap().status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn gateway_maps_truncated_cgi_output_to_bad_gateway_on_any_exit() {
        for app_status in [0, 7] {
            let (conn, backend) = duplex(1024);
            let gateway = gateway(conn, ClientOptions::default());
            let server = FastCgiServer::new(service_fn(move || async move {
                let mut response = FastCgiResponse::new(&b"Content-Length: 10\r\n\r\npartial"[..]);
                response.app_status = app_status;
                Ok::<_, Infallible>(response)
            }));
            let (backend_result, response) = join!(
                Box::pin(server.serve_connection(backend)),
                Box::pin(gateway.serve(request())),
            );
            backend_result.unwrap();
            assert_eq!(response.unwrap().status(), StatusCode::BAD_GATEWAY);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn gateway_accepts_a_delayed_response_with_longer_or_disabled_read_timeout() {
        for (options, expected_status) in [
            (ClientOptions::default(), StatusCode::BAD_GATEWAY),
            (
                ClientOptions::default().with_read_timeout(Duration::from_secs(40)),
                StatusCode::OK,
            ),
            (
                ClientOptions::default().without_read_timeout(),
                StatusCode::OK,
            ),
        ] {
            let (conn, backend) = duplex(1024);
            let gateway = gateway(conn, options);
            let server = FastCgiServer::new(service_fn(async || {
                sleep(Duration::from_secs(35)).await;
                Ok::<_, Infallible>(FastCgiResponse::new(&b"X-Backend: ready\r\n\r\n"[..]))
            }));
            let (backend_result, response) = join!(
                Box::pin(server.serve_connection(backend)),
                Box::pin(gateway.serve(request())),
            );
            let response = response.unwrap();
            assert_eq!(response.status(), expected_status);
            if expected_status == StatusCode::OK {
                backend_result.unwrap();
                assert_eq!(response.headers()["x-backend"], "ready");
            }
        }
    }

    #[tokio::test]
    async fn gateway_maps_peer_rejections_to_http_statuses() {
        for (end, status) in [
            (
                EndRequestBody::overloaded(),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (EndRequestBody::cant_mpx_conn(), StatusCode::BAD_GATEWAY),
            (EndRequestBody::unknown_role(), StatusCode::BAD_GATEWAY),
        ] {
            let (conn, mut backend) = duplex(1024);
            let gateway = gateway(conn, ClientOptions::default());
            let peer = async {
                let begin = RecordHeader::read_from(&mut backend).await.unwrap();
                assert_eq!(begin.record_type, RecordType::BeginRequest);
                BeginRequestBody::read_from(&mut backend).await.unwrap();
                RecordHeader::new(RecordType::EndRequest, begin.request_id, 8)
                    .write_to(&mut backend)
                    .await
                    .unwrap();
                end.write_to(&mut backend).await.unwrap();
            };
            let ((), response) = join!(peer, gateway.serve(request()));
            assert_eq!(response.unwrap().status(), status);
        }
    }
}
