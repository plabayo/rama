//! HTTP-to-FastCGI client types.

use tokio::io::{AsyncRead, AsyncWrite};

use rama_core::{
    Service,
    error::{BoxError, ErrorContext as _},
    extensions::ExtensionsRef,
};
use rama_http_types::{Request, Response};
use rama_net::client::EstablishedClientConnection;
use rama_utils::macros::{define_inner_service_accessors, generate_set_and_with};

use crate::client::{ClientOptions, FastCgiClientRequest, send_on_with_options};

use super::convert::{fastcgi_response_to_http, http_request_to_fastcgi};

/// A connector that translates HTTP requests into FastCGI connections.
///
/// Wraps an inner FastCGI connector `S`. When called with an HTTP [`Request`], it
/// maps HTTP metadata to CGI environment variables (without buffering the body —
/// the body becomes a streaming [`FastCgiBody`][crate::body::FastCgiBody]
/// wrapping the original `Body` stream), then hands the resulting
/// [`FastCgiClientRequest`] to the inner connector.
///
/// ### Why the conversion happens *before* the connection
///
/// `EstablishedClientConnection<IO, Req>` is generic on the request type that
/// flows back to the caller alongside the established IO. The inner connector
/// must therefore see a `FastCgiClientRequest`, not a `Request<Body>`:
///
/// - the inner connector may route on FastCGI-shaped routing extensions
///   (Unix-socket path per `SCRIPT_FILENAME`, pool key per backend tag, …);
/// - it allows the connector implementor to inspect / annotate the
///   `FastCgiClientRequest::extensions` field — a stable interface across
///   transports — rather than HTTP-specific request parts;
/// - the body stays a stream (no `.collect()`); the conversion is essentially
///   metadata-only, so doing it before the connect is cheap.
///
/// The returned [`EstablishedClientConnection`] carries the IO stream ready for
/// use with [`send_on`][crate::client::send_on] or inside [`FastCgiHttpClient`].
#[derive(Debug, Clone, ExtensionsRef)]
pub struct FastCgiHttpClientConnector<S> {
    inner: S,
}

impl<S> FastCgiHttpClientConnector<S> {
    /// Create a new [`FastCgiHttpClientConnector`] wrapping `inner`.
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    define_inner_service_accessors!();
}

impl<S, IO> Service<Request> for FastCgiHttpClientConnector<S>
where
    S: Service<
            FastCgiClientRequest,
            Output = EstablishedClientConnection<IO, FastCgiClientRequest>,
            Error: Into<BoxError>,
        >,
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = EstablishedClientConnection<IO, FastCgiClientRequest>;
    type Error = BoxError;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        let fcgi_req = http_request_to_fastcgi(req)
            .await
            .context("convert http request to FastCGI")?;
        self.inner
            .serve(fcgi_req)
            .await
            .context("serve converted FastCGI request")
    }
}

/// HTTP-to-FastCGI client.
///
/// Wraps an inner FastCGI connector `S` — the same type that
/// [`FastCgiClient`][crate::client::FastCgiClient] accepts — and provides a
/// fully HTTP-native interface:
///
/// 1. Collects the HTTP request body.
/// 2. Maps HTTP metadata to CGI environment variables.
/// 3. Connects to the backend via the inner connector.
/// 4. Runs the FastCGI exchange.
/// 5. Parses the CGI stdout into an HTTP [`Response`].
///
/// Exchange failures carry a [`ClientError`][crate::client::ClientError] in the error chain.
#[derive(Debug, Clone, ExtensionsRef)]
pub struct FastCgiHttpClient<S> {
    inner: S,
    options: ClientOptions,
}

impl<S> FastCgiHttpClient<S> {
    /// Create a new [`FastCgiHttpClient`] with the given connector and [`ClientOptions::default()`].
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            options: ClientOptions::default(),
        }
    }

    generate_set_and_with! {
        /// Replace the [`ClientOptions`] used for sending requests.
        pub fn options(mut self, options: ClientOptions) -> Self {
            self.options = options;
            self
        }
    }

    /// Get a reference to the current [`ClientOptions`].
    pub fn options(&self) -> &ClientOptions {
        &self.options
    }

    define_inner_service_accessors!();
}

impl<S, IO> Service<Request> for FastCgiHttpClient<S>
where
    S: Service<
            FastCgiClientRequest,
            Output = EstablishedClientConnection<IO, FastCgiClientRequest>,
            Error: Into<BoxError>,
        >,
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = Response;
    type Error = BoxError;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        let method = req.method().clone();
        let fcgi_req = http_request_to_fastcgi(req)
            .await
            .context("FastCgiHttpClient: build CGI environment from HTTP request")?;
        let EstablishedClientConnection {
            input: fcgi_req,
            mut conn,
        } = self
            .inner
            .serve(fcgi_req)
            .await
            .map_err(Into::into)
            .context("FastCgiHttpClient: establish backend connection")?;
        let fcgi_resp = send_on_with_options(&mut conn, 1, fcgi_req, false, &self.options)
            .await
            .context("FastCgiHttpClient: run FastCGI exchange")?;
        fastcgi_response_to_http(fcgi_resp, &method)
            .context("FastCgiHttpClient: convert FastCGI response to HTTP")
    }
}

#[cfg(test)]
mod tests {
    use std::{convert::Infallible, future::ready, sync::Arc, time::Duration};

    use super::*;
    use parking_lot::Mutex;
    use rama_core::{
        bytes::Bytes,
        combinators::Either,
        error::error_chain,
        extensions::ExtensionsRef,
        futures::{StreamExt as _, stream},
        service::service_fn,
    };
    use rama_http_types::{Body, Method, StatusCode, body::BodyExtractExt as _, header};
    use tokio::{
        io::{BufWriter, duplex},
        join, spawn,
        time::timeout,
    };

    use crate::{
        client::ClientError,
        http::{FastCgiHttpService, env::FastCgiHttpEnv},
        server::{FastCgiResponse, FastCgiServer},
    };

    #[tokio::test]
    async fn one_shot_server_completes_after_responding_during_upload() {
        let server = FastCgiServer::new(FastCgiHttpService::new(service_fn(
            |mut request: Request| async move {
                let chunk = request.body_mut().chunk().await.unwrap().unwrap();
                assert_eq!(chunk, b"upload"[..]);
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(StatusCode::PAYLOAD_TOO_LARGE)
                        .body(Body::empty())
                        .unwrap(),
                )
            },
        )));
        for buffered in [false, true] {
            let (conn, backend) = duplex(1024);
            let (conn, backend) = if buffered {
                (
                    Either::A(BufWriter::new(conn)),
                    Either::A(BufWriter::new(backend)),
                )
            } else {
                (Either::B(conn), Either::B(backend))
            };
            let conn = Mutex::new(Some(conn));
            let client = FastCgiHttpClient::new(service_fn(move |input: FastCgiClientRequest| {
                let conn = conn.lock().take().unwrap();
                ready(Ok::<_, Infallible>(EstablishedClientConnection {
                    input,
                    conn,
                }))
            }));
            let upload = stream::iter([Ok::<_, Infallible>(Bytes::from_static(b"upload"))])
                .chain(stream::pending());
            let request = Request::builder()
                .method(Method::POST)
                .uri("http://localhost/")
                .body(Body::from_stream(upload))
                .unwrap();

            let (backend_result, response) = timeout(Duration::from_secs(5), async {
                join!(
                    Box::pin(server.serve_connection(backend)),
                    Box::pin(client.serve(request)),
                )
            })
            .await
            .unwrap();
            assert_eq!(response.unwrap().status(), StatusCode::PAYLOAD_TOO_LARGE);
            backend_result.unwrap();
        }
    }

    #[tokio::test]
    async fn fastcgi_backend_protocol_switch_is_rejected() {
        let client = FastCgiHttpClient::new(service_fn(async |input: FastCgiClientRequest| {
            let (conn, backend) = duplex(1024);
            let server = FastCgiServer::new(service_fn(|| {
                ready(Ok::<_, Infallible>(FastCgiResponse::new(Bytes::from_static(
                    b"Status: 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                ))))
            }));
            spawn(async move { server.serve_connection(backend).await.unwrap() });
            Ok::<_, BoxError>(EstablishedClientConnection { input, conn })
        }));
        let request = Request::builder()
            .uri("http://localhost/")
            .body(Body::empty())
            .unwrap();

        client.serve(request).await.unwrap_err();
    }

    #[tokio::test]
    async fn fastcgi_service_protocol_switch_reports_application_failure() {
        let (conn, backend) = duplex(1024);
        let conn = Mutex::new(Some(conn));
        let client = FastCgiHttpClient::new(service_fn(move |input: FastCgiClientRequest| {
            let conn = conn.lock().take().unwrap();
            ready(Ok::<_, Infallible>(EstablishedClientConnection {
                input,
                conn,
            }))
        }));
        let server = FastCgiServer::new(FastCgiHttpService::new(service_fn(|| {
            let response = Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, "websocket")
                .body(Body::empty())
                .unwrap();
            ready(Ok::<_, Infallible>(response))
        })));
        let request = Request::builder()
            .uri("http://localhost/")
            .body(Body::empty())
            .unwrap();

        let (backend_result, response) =
            join!(server.serve_connection(backend), client.serve(request));
        backend_result.unwrap_err();
        let error = response.unwrap_err();
        let error = error_chain(error.as_ref())
            .find_map(|source| source.downcast_ref::<ClientError>())
            .unwrap();
        assert_eq!(error.app_status(), Some(1));
        assert!(!error.stderr().is_empty());
        assert!(!error.is_overloaded());
        assert!(!error.is_cant_mpx_conn());
        assert!(!error.is_unknown_role());
    }

    #[tokio::test]
    async fn fastcgi_backend_with_incomplete_headers_reports_application_failure() {
        let client = FastCgiHttpClient::new(service_fn(async |input: FastCgiClientRequest| {
            let (conn, backend) = duplex(1024);
            let server = FastCgiServer::new(service_fn(|| {
                let mut response = FastCgiResponse::new(&b"Content-Type: text/plain\r\n"[..])
                    .with_stderr(&b"script failed"[..]);
                response.app_status = 7;
                ready(Ok::<_, Infallible>(response))
            }));
            spawn(async move { server.serve_connection(backend).await.unwrap() });
            Ok::<_, BoxError>(EstablishedClientConnection { input, conn })
        }));
        let request = Request::builder()
            .uri("http://localhost/")
            .body(Body::empty())
            .unwrap();

        let error = client.serve(request).await.unwrap_err();
        let error = error_chain(error.as_ref())
            .find_map(|source| source.downcast_ref::<ClientError>())
            .unwrap();
        assert_eq!(error.app_status(), Some(7));
        assert_eq!(error.stderr(), b"script failed");
    }

    #[tokio::test]
    async fn head_requests_preserve_the_declared_length_without_a_body() {
        for app_status in [0, 7] {
            let client =
                FastCgiHttpClient::new(service_fn(move |input: FastCgiClientRequest| async move {
                    let (conn, backend) = duplex(1024);
                    let server = FastCgiServer::new(service_fn(move || {
                        let mut response = FastCgiResponse::new(&b"Content-Length: 9\r\n\r\n"[..]);
                        response.app_status = app_status;
                        ready(Ok::<_, Infallible>(response))
                    }));
                    spawn(async move { server.serve_connection(backend).await.unwrap() });
                    Ok::<_, BoxError>(EstablishedClientConnection { input, conn })
                }));
            let request = Request::builder()
                .method(Method::HEAD)
                .uri("http://localhost/")
                .body(Body::empty())
                .unwrap();

            let response = client.serve(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_LENGTH], "9");
            assert!(response.try_into_string().await.unwrap().is_empty());
        }
    }

    /// Connector that records the converted `FastCgiClientRequest` (so the
    /// test can assert the env override propagated end-to-end through
    /// `FastCgiHttpClientConnector`) and returns a dead duplex IO.
    #[derive(Clone)]
    struct CapturingConnector(Arc<Mutex<Option<FastCgiClientRequest>>>);

    impl Service<FastCgiClientRequest> for CapturingConnector {
        type Output = EstablishedClientConnection<tokio::io::DuplexStream, FastCgiClientRequest>;
        type Error = BoxError;
        async fn serve(&self, input: FastCgiClientRequest) -> Result<Self::Output, Self::Error> {
            let (a, _b) = duplex(64);
            // Stash the request for the test to inspect, replacing extensions
            // we don't need to clone.
            let snapshot = FastCgiClientRequest::new(input.params.clone());
            *self.0.lock() = Some(snapshot);
            Ok(EstablishedClientConnection { input, conn: a })
        }
    }

    /// FastCgiHttpEnv attached to the HTTP request must survive the
    /// connector layer and land on the FastCgiClientRequest the inner
    /// connector sees.
    #[tokio::test]
    async fn test_http_connector_propagates_env_override() {
        let captured: Arc<Mutex<Option<FastCgiClientRequest>>> = Arc::new(Mutex::new(None));
        let connector = FastCgiHttpClientConnector::new(CapturingConnector(Arc::clone(&captured)));

        let req = Request::builder()
            .method("GET")
            .uri("http://example.com/")
            .header("host", "example.com")
            .body(Body::empty())
            .unwrap();
        req.extensions().insert(
            FastCgiHttpEnv::new()
                .with_redirect_status("418")
                .with_server_software("override/1.0"),
        );

        let _est = connector.serve(req).await.unwrap();
        let captured = captured.lock().take().expect("connector was called");
        let find = |k: &[u8]| -> Option<Bytes> {
            captured
                .params
                .iter()
                .find(|(n, _)| n.as_ref() == k)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(find(b"REDIRECT_STATUS").as_deref(), Some(b"418".as_ref()));
        assert_eq!(
            find(b"SERVER_SOFTWARE").as_deref(),
            Some(b"override/1.0".as_ref())
        );
    }
}
