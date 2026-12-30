//! Rama HTTP server module.

use super::HttpServeResult;
use super::core_conn::HttpCoreConnServer;
use rama_core::Service;
use rama_core::error::BoxError;
use rama_core::extensions::ExtensionsRef;
use rama_core::graceful::{Cause, Scope, WeakScope, enter_scope_with};
use rama_core::io::Io;
use rama_http::service::web::response::IntoResponse;
#[cfg(feature = "quic")]
use rama_http_core::h3::transport;
use rama_http_core::server::conn::auto::Builder as AutoConnBuilder;
use rama_http_core::server::conn::http1::Builder as Http1ConnBuilder;
use rama_http_core::server::conn::http2::Builder as H2ConnBuilder;
use rama_http_types::Request;
use rama_net::address::SocketAddress;
use rama_tcp::server::TcpListener;
use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;

#[cfg(target_family = "unix")]
use ::{rama_unix::server::UnixListener, std::path::Path};

/// A builder for configuring and listening over HTTP using a [`Service`].
///
/// Supported protocols: HTTP/1, H2, Auto (HTTP/1 + H2), and with the `quic` feature H3 over QUIC.
///
/// Adds no `Server` or `Date` response fields: use [`AddRequiredResponseHeadersLayer`]
/// or your own layer. Core relays responses as-is; header policy lives in layers.
///
/// [`AddRequiredResponseHeadersLayer`]: rama_http::layer::required_header::AddRequiredResponseHeadersLayer
///
/// [`Service`]: rama_core::Service
#[derive(Debug, Clone)]
pub struct HttpServer<B> {
    builder: B,
    scope: WeakScope,
}

impl Default for HttpServer<AutoConnBuilder> {
    #[inline(always)]
    fn default() -> Self {
        Self::auto(WeakScope::detached())
    }
}

impl HttpServer<Http1ConnBuilder> {
    /// Create a new http/1.1 `Builder` with default settings.
    #[must_use]
    pub fn new_http1(scope: impl Into<WeakScope>) -> Self {
        let scope = scope.into();
        Self {
            builder: Http1ConnBuilder::new(),
            scope,
        }
    }
}

impl HttpServer<Http1ConnBuilder> {
    /// Http1 configuration.
    pub fn http1(&mut self) -> &Http1ConnBuilder {
        &self.builder
    }

    /// Http1 mutable configuration.
    pub fn http1_mut(&mut self) -> &mut Http1ConnBuilder {
        &mut self.builder
    }
}

impl HttpServer<H2ConnBuilder> {
    /// Create a new h2 `Builder` with default settings.
    #[must_use]
    pub fn new_h2(scope: impl Into<WeakScope>) -> Self {
        let scope = scope.into();
        Self {
            builder: H2ConnBuilder::new(scope.clone()),
            scope,
        }
    }
}

impl HttpServer<H2ConnBuilder> {
    /// H2 configuration.
    pub fn h2(&self) -> &H2ConnBuilder {
        &self.builder
    }

    /// H2 mutable configuration.
    pub fn h2_mut(&mut self) -> &mut H2ConnBuilder {
        &mut self.builder
    }
}

impl HttpServer<AutoConnBuilder> {
    /// Create a new dual http/1.1 + h2 `Builder` with default settings.
    #[must_use]
    pub fn auto(scope: impl Into<WeakScope>) -> Self {
        let scope = scope.into();
        Self {
            builder: AutoConnBuilder::new(scope.clone()),
            scope,
        }
    }
}

impl HttpServer<AutoConnBuilder> {
    pub(crate) fn auto_builder(&self) -> &AutoConnBuilder {
        &self.builder
    }

    pub(crate) async fn serve_after_detection<S, Response, IO>(
        &self,
        stream: IO,
        detection: rama_http_core::server::conn::auto::Detection,
        service: S,
    ) -> HttpServeResult
    where
        S: Service<Request, Output = Response, Error = Infallible> + Clone,
        Response: IntoResponse + Send + 'static,
        IO: Io + ExtensionsRef,
    {
        let scope = connection_scope(&stream, &self.scope);
        super::core_conn::serve_auto(stream, service, scope, |stream, service| {
            self.builder
                .serve_detected_with_upgrades(stream, service, detection)
        })
        .await
    }

    #[inline(always)]
    /// Http1 builder.
    pub fn http1(&self) -> &Http1ConnBuilder {
        self.builder.http1()
    }

    #[inline(always)]
    /// Http1 mutable builder.
    pub fn http1_mut(&mut self) -> &mut Http1ConnBuilder {
        self.builder.http1_mut()
    }

    #[inline(always)]
    /// H2 builder.
    pub fn h2(&self) -> &H2ConnBuilder {
        self.builder.h2()
    }

    #[inline(always)]
    /// H2 mutable builder.
    pub fn h2_mut(&mut self) -> &mut H2ConnBuilder {
        self.builder.h2_mut()
    }
}

impl<B> HttpServer<B>
where
    B: HttpCoreConnServer,
{
    /// Turn this `HttpServer` into a [`Service`] that can be used to serve
    /// IO Byte streams (e.g. a TCP Stream) as HTTP.
    pub fn service<S: Clone>(self, service: S) -> HttpService<B, S> {
        HttpService {
            scope: self.scope.clone(),
            builder: Arc::new(self.builder),
            service,
        }
    }

    /// Serve a single IO Byte Stream (e.g. a TCP Stream) as HTTP.
    pub async fn serve<S, Response, IO>(&self, stream: IO, service: S) -> HttpServeResult
    where
        S: Service<Request, Output = Response, Error = Infallible> + Clone,
        Response: IntoResponse + Send + 'static,
        IO: Io + ExtensionsRef,
    {
        let scope = connection_scope(&stream, &self.scope);
        self.builder
            .http_core_serve_connection(stream, service, scope)
            .await
    }

    /// Listen for connections on the given [`SocketAddress`], serving HTTP connections.
    ///
    /// It's a shortcut in case you don't need to operate on the transport layer directly.
    pub async fn listen<S, Response, A>(self, address: A, service: S) -> HttpServeResult
    where
        S: Service<Request, Output = Response, Error = Infallible> + Clone,
        Response: IntoResponse + Send + 'static,
        A: TryInto<SocketAddress, Error: Into<BoxError>>,
    {
        let tcp = TcpListener::bind_address(address, self.scope.clone()).await?;
        let service = HttpService {
            scope: self.scope.clone(),
            builder: Arc::new(self.builder),
            service,
        };
        tcp.serve(service).await;
        Ok(())
    }

    #[cfg(target_family = "unix")]
    #[cfg_attr(docsrs, doc(cfg(target_family = "unix")))]
    /// Listen for connections on the given [`Path`], using a unix (domain) socket, serving HTTP connections.
    ///
    /// It's a shortcut in case you don't need to operate on the unix transport layer directly.
    pub async fn listen_unix<S, Response, P>(self, path: P, service: S) -> HttpServeResult
    where
        S: Service<Request, Output = Response, Error = Infallible>,
        Response: IntoResponse + Send + 'static,
        P: AsRef<Path>,
    {
        let socket = UnixListener::bind_path(path, self.scope.clone()).await?;
        let service = HttpService {
            scope: self.scope.clone(),
            builder: Arc::new(self.builder),
            service: Arc::new(service),
        };
        socket.serve(service).await;
        Ok(())
    }
}

/// A child of the scope the connection runs in merged with the server's own, which everything
/// served on the connection sees (a new root without either, so every connection can be
/// ended on its own). A connection arriving in a closing scope gets an aborted one, which
/// drops it at once.
fn connection_scope<IO: ExtensionsRef>(io: &IO, own: &WeakScope) -> Scope {
    enter_scope_with(io.extensions(), own).unwrap_or_else(|_closed| {
        let scope = Scope::new();
        scope.abort(Cause::Reason("the connection's scope is closed"));
        scope
    })
}

/// A [`Service`] that can be used to serve IO Byte streams (e.g. a TCP Stream) as HTTP.
pub struct HttpService<B, S> {
    scope: WeakScope,
    builder: Arc<B>,
    service: S,
}

impl<B, S> std::fmt::Debug for HttpService<B, S>
where
    B: fmt::Debug,
    S: fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpService")
            .field("scope", &self.scope)
            .field("builder", &self.builder)
            .field("service", &self.service)
            .finish()
    }
}

impl<B, S: Clone> Clone for HttpService<B, S> {
    fn clone(&self) -> Self {
        Self {
            scope: self.scope.clone(),
            builder: self.builder.clone(),
            service: self.service.clone(),
        }
    }
}

impl<B, S, Response, IO> Service<IO> for HttpService<B, S>
where
    B: HttpCoreConnServer,
    S: Service<Request, Output = Response, Error = Infallible> + Clone,
    Response: IntoResponse + Send + 'static,
    IO: Io + ExtensionsRef,
{
    type Output = ();
    type Error = rama_core::error::BoxError;

    fn serve(
        &self,
        stream: IO,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + '_ {
        let service = self.service.clone();
        let scope = connection_scope(&stream, &self.scope);
        self.builder
            .http_core_serve_connection(stream, service, scope)
    }
}

#[cfg(feature = "quic")]
#[cfg_attr(docsrs, doc(cfg(feature = "quic")))]
impl HttpServer<rama_http_core::h3::connection::Config> {
    /// Create an HTTP/3 server for QUIC connections negotiated with the `h3` ALPN.
    #[must_use]
    pub fn new_http3(scope: impl Into<WeakScope>) -> Self {
        let scope = scope.into();
        Self {
            builder: rama_http_core::h3::connection::Config::default(),
            scope,
        }
    }

    /// HTTP/3 connection limits.
    pub fn http3(&self) -> &rama_http_core::h3::connection::Config {
        &self.builder
    }

    /// Mutable HTTP/3 connection limits.
    pub fn http3_mut(&mut self) -> &mut rama_http_core::h3::connection::Config {
        &mut self.builder
    }

    /// Turn this server into a service for accepted QUIC connections.
    pub fn service<S: Clone>(
        self,
        service: S,
    ) -> HttpService<rama_http_core::h3::connection::Config, S> {
        HttpService {
            scope: self.scope.clone(),
            builder: Arc::new(self.builder),
            service,
        }
    }

    /// Serve a QUIC connection through the ordinary Rama HTTP service interface.
    pub async fn serve<C, S, Response>(&self, connection: C, service: S) -> HttpServeResult
    where
        C: transport::Connection,
        S: Service<Request, Output = Response, Error = Infallible> + Clone,
        Response: IntoResponse + Send + 'static,
    {
        let scope = connection_scope(&connection, &self.scope);
        crate::server::h3::serve(connection, self.builder.clone(), scope, service).await
    }
}

#[cfg(feature = "quic")]
impl<C, S, Response> Service<C> for HttpService<rama_http_core::h3::connection::Config, S>
where
    C: transport::Connection,
    S: Service<Request, Output = Response, Error = Infallible> + Clone,
    Response: IntoResponse + Send + 'static,
{
    type Output = ();
    type Error = BoxError;

    async fn serve(&self, connection: C) -> HttpServeResult {
        let scope = connection_scope(&connection, &self.scope);
        crate::server::h3::serve(
            connection,
            self.builder.as_ref().clone(),
            scope,
            self.service.clone(),
        )
        .await
    }
}
