//! Build native HTTP stacks at startup. Only explicit script hooks execute per request.

mod forwarded;
mod hooks;
mod policies;

use crate::{
    Request, Response, StatusCode,
    matcher::HttpMatcher,
    service::{
        fs::{ServeDir, ServeFile},
        web::{Router, response::IntoResponse},
    },
};
pub use hooks::{
    Middleware, MiddlewareService, endpoint, endpoint_named, middleware, middleware_named,
    register_handlers,
};
use rama_core::extensions::Extensions;
use rama_core::{
    Layer, Service,
    error::{BoxError, BoxErrorExt as _},
    service::{BoxService, service_fn},
};
use rama_net::rate::Traffic;
use rama_net::{client_ip::ClientIp, roto::Networks};
use rama_roto::Declaration;
use rama_roto::{Library, Object, Program};
use std::{convert::Infallible, sync::Arc};

rama_roto::types! {
    fn register_listeners {
        /// An HTTP listener address.
        type HttpListener = Listener;
    }
}

rama_roto::types! {
    fn register_services {
        /// A native HTTP service or router.
        type HttpService = HttpService;

        /// Middleware applied in request order.
        type HttpLayer = HttpLayer;
    }
}

/// A resolved service. Keep native router dispatch and fixed responses inline.
#[derive(Clone)]
pub struct Endpoint(Dispatch);

#[derive(Clone)]
enum Dispatch {
    Router(Arc<Router>),
    Status(StatusCode),
    Dynamic(BoxService<Request, Response, Infallible>),
}

impl Endpoint {
    pub fn new(svc: impl Service<Request, Output = Response, Error = Infallible>) -> Self {
        Self(Dispatch::Dynamic(svc.boxed()))
    }
}

impl Service<Request> for Endpoint {
    type Output = Response;

    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Response, Infallible> {
        match &self.0 {
            Dispatch::Router(router) => Ok(router
                .serve(req)
                .await
                .unwrap_or_else(IntoResponse::into_response)),
            Dispatch::Status(status) => Ok(status.into_response()),
            Dispatch::Dynamic(svc) => svc.serve(req).await,
        }
    }
}

fn boxed(svc: impl Service<Request, Output = Response, Error = Infallible>) -> Endpoint {
    Endpoint::new(svc)
}

type Build = Arc<dyn Fn(&mut Program) -> Result<Endpoint, BoxError> + Send + Sync>;

type Wrap = Box<dyn Fn(&mut Program, Endpoint) -> Result<Endpoint, BoxError> + Send + Sync>;

pub struct HttpLayer(Wrap);

impl HttpLayer {
    /// Make a native layer available to a script that composes HTTP services.
    pub fn native<L>(layer: L) -> Object<Self>
    where
        L: Layer<Endpoint> + Send + Sync + 'static,
        L::Service: Service<Request, Output = Response, Error = Infallible>,
    {
        Object::new(Self(Box::new(move |_, inner| {
            Ok(boxed(layer.layer(inner)))
        })))
    }
}

#[derive(Clone)]
enum Route {
    Get(String),
    Prefix(String),
    Post(String),
    Put(String),
    Delete(String),
    Patch(String),
    Domain(String),
    Fallback,
}

#[derive(Clone)]
enum ServiceKind {
    Status(StatusCode),
    Build(Build),
    Router(Vec<(Route, Object<HttpService>)>),
}

#[derive(Clone)]
pub struct HttpService(ServiceKind);

impl HttpService {
    /// Initialize an asynchronous native service once during host startup.
    /// Hosts must prepare the program's startup tasks after resolving services.
    pub fn deferred<F, Fut, S>(init: F) -> Object<Self>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<S, BoxError>> + Send + 'static,
        S: Service<Request, Output = Response, Error = Infallible>,
    {
        struct Ready<S>(Arc<std::sync::OnceLock<S>>);

        impl<S: Service<Request, Output = Response, Error = Infallible>> Service<Request> for Ready<S> {
            type Output = Response;

            type Error = Infallible;

            async fn serve(&self, req: Request) -> Result<Response, Infallible> {
                match self.0.get() {
                    Some(svc) => svc.serve(req).await,
                    None => Ok(StatusCode::SERVICE_UNAVAILABLE.into_response()),
                }
            }
        }

        let cell = Arc::new(std::sync::OnceLock::new());
        let service = boxed(Ready(cell.clone()));
        let init = parking_lot::Mutex::new(Some(init));
        Self::build(move |program| {
            let init = init.lock().take();
            if let Some(init) = init {
                let cell = cell.clone();
                program.defer(async move {
                    cell.set(init().await?).map_err(|_service| {
                        BoxError::from_static_str("service already initialized")
                    })
                });
            }
            Ok(service.clone())
        })
    }

    /// Wrap a Rust service factory. Resolution happens before serving.
    pub fn build(
        f: impl Fn(&mut Program) -> Result<Endpoint, BoxError> + Send + Sync + 'static,
    ) -> Object<Self> {
        Object::new(Self(ServiceKind::Build(Arc::new(f))))
    }

    pub fn native(
        svc: impl Service<Request, Output = Response, Error = Infallible>,
    ) -> Object<Self> {
        let svc = boxed(svc);
        Self::build(move |_| Ok(svc.clone()))
    }

    fn route(mut router: Object<Self>, route: Route, svc: Object<Self>) -> Object<Self> {
        let ServiceKind::Router(routes) = &mut router.make_mut().0 else {
            return Self::build(|_| Err(BoxError::from_static_str("routes require http.router()")));
        };
        if matches!(route, Route::Fallback)
            && routes.iter().any(|(r, _)| matches!(r, Route::Fallback))
        {
            return Self::build(|_| Err(BoxError::from_static_str("duplicate not_found service")));
        }
        routes.push((route, svc));
        router
    }

    pub fn resolve(&self, program: &mut Program) -> Result<Endpoint, BoxError> {
        match &self.0 {
            ServiceKind::Status(code) => Ok(Endpoint(Dispatch::Status(*code))),
            ServiceKind::Build(build) => build(program),
            ServiceKind::Router(routes) => {
                let mut router = Router::new();
                for (route, svc) in routes {
                    let svc = svc.resolve(program)?;
                    // Router stores its own boxed routes. Pass fixed responses directly.
                    macro_rules! install {
                        ($service:expr) => {
                            match route {
                                Route::Get(path) => router.set_get(path, $service),
                                Route::Post(path) => router.set_post(path, $service),
                                Route::Put(path) => router.set_put(path, $service),
                                Route::Patch(path) => router.set_patch(path, $service),
                                Route::Delete(path) => router.set_delete(path, $service),
                                Route::Prefix(path) => {
                                    router.set_matcher(HttpMatcher::path_prefix(path), $service)
                                }
                                Route::Domain(name) => {
                                    router.set_matcher(HttpMatcher::domain(name.parse()?), $service)
                                }
                                Route::Fallback => router.set_not_found($service),
                            }
                        };
                    }

                    match svc.0 {
                        Dispatch::Status(status) => install!(status),
                        _ => install!(svc),
                    };
                }
                Ok(Endpoint(Dispatch::Router(Arc::new(router))))
            }
        }
    }
}

#[derive(Clone)]
pub struct Listener {
    /// Host-defined listener options. Fork before modifying a shared declaration.
    pub extensions: Extensions,
    pub traffic: Traffic,
    declaration: Declaration,
    pub address: String,
    #[cfg(feature = "tls")]
    pub capture_client_hello: bool,
    pub capture_http2: bool,
    pub watched_bundle: Option<std::path::PathBuf>,
    pub identity: Option<(std::path::PathBuf, std::path::PathBuf)>,
}

fn single_file(path: std::path::PathBuf, mime: Option<String>) -> Object<HttpService> {
    HttpService::build(move |_| {
        if !path.is_file() {
            return Err(format!("missing file {}", path.display()).into());
        }
        Ok(boxed(match &mime {
            Some(mime) => ServeFile::new_with_mime(&path, mime.parse()?),
            None => ServeFile::new(&path),
        }))
    })
}

fn register_layers(lib: &mut Library) -> Result<(), BoxError> {
    rama_roto::methods!(lib, HttpService, {
        /// Add a GET route to a router.
        #[rust = "rama::http::service::web::Router::with_get"]
        fn get(r, path: String, service: Object<HttpService>) {
            HttpService::route(r, Route::Get(path), service)
        }

        /// Add a POST route to a router.
        #[rust = "rama::http::service::web::Router::with_post"]
        fn post(r, path: String, service: Object<HttpService>) {
            HttpService::route(r, Route::Post(path), service)
        }

        /// Add a PUT route to a router.
        #[rust = "rama::http::service::web::Router::with_put"]
        fn put(r, path: String, service: Object<HttpService>) {
            HttpService::route(r, Route::Put(path), service)
        }

        /// Add a PATCH route to a router.
        #[rust = "rama::http::service::web::Router::with_patch"]
        fn patch(r, path: String, service: Object<HttpService>) {
            HttpService::route(r, Route::Patch(path), service)
        }

        /// Add a DELETE route to a router.
        #[rust = "rama::http::service::web::Router::with_delete"]
        fn delete(r, path: String, service: Object<HttpService>) {
            HttpService::route(r, Route::Delete(path), service)
        }

        /// Match a request domain and preserve the original URI.
        #[rust = "rama::http::matcher::HttpMatcher::domain"]
        fn domain(r, name: String, service: Object<HttpService>) {
            HttpService::route(r, Route::Domain(name), service)
        }

        /// Override the default 404 service.
        #[rust = "rama::http::service::web::Router::with_not_found"]
        fn not_found(r, service: Object<HttpService>) {
            HttpService::route(r, Route::Fallback, service)
        }

        /// Match any method and preserve the full request URI. The target decides
        /// which methods it accepts. For example, `http.files` allows GET and HEAD.
        #[rust = "rama::http::matcher::HttpMatcher::path_prefix"]
        fn path_prefix(r, path: String, service: Object<HttpService>) {
            HttpService::route(r, Route::Prefix(path), service)
        }

        /// The first layer sees the request first and the response last.
        fn layers(service, layers: Vec<Object<HttpLayer>>) {
            HttpService::build(move |program| {
                let mut svc = service.resolve(program)?;
                for layer in layers.iter().rev() {
                    svc = (layer.0)(program, svc)?
                }
                Ok(svc)
            })
        }
    })
}

fn register_types(lib: &mut Library) -> Result<(), BoxError> {
    hooks::register(lib)?;
    register_services(lib)
}

/// Register HTTP services after `rama_net::roto::register` or
/// `rama_net::roto::register_snapshot`. The host collects listener declarations and
/// resolves their services after the program returns.
pub fn register(
    lib: &mut Library,
    base: std::path::PathBuf,
    listen: impl Fn(Listener, Object<HttpService>) + Send + Sync + 'static,
) -> Result<(), BoxError> {
    rama_net::roto::register_listener_limits::<Listener>(lib)?;
    register_types(lib)?;
    forwarded::register(lib)?;
    register_listeners(lib)?;

    let tls_base = base.clone();
    rama_roto::methods!(lib, Listener, {
        /// Serve HTTPS using PEM files relative to the script. Sessions stay in this process.
        fn tls(mut l, certificate: String, key: String) {
            l.make_mut().identity = Some((tls_base.join(certificate), tls_base.join(key)));
            l
        }

        #[cfg(feature = "tls")]
        /// Retain the TLS ClientHello for JA3, JA4 and PeetPrint. Requires `tls()`.
        fn capture_client_hello(mut l) {
            l.make_mut().capture_client_hello = true;
            l
        }

        /// Observe HTTP/2 connection setup for Request.akamai_h2().
        fn capture_http2(mut l) {
            l.make_mut().capture_http2 = true;
            l
        }

        /// Attach a service to this listener.
        fn serve(l, service: Object<HttpService>) {
            l.declaration.complete();
            listen(l.into_inner(), service)
        }
    })?;
    register_layers(lib)?;

    let diagnostics = lib.diagnostics();
    let invalid_status = diagnostics.clone();
    lib.module(
        "http",
        "Compose listeners, routers, endpoints and middleware.",
        |m| {
            let file_base = base.clone();
            let mime_base = base.clone();
            policies::register(m, diagnostics.clone())?;
            hooks::functions(m)?;
            forwarded::functions(m)?;

            rama_roto::functions!(m, {
                /// Declare an HTTP TCP listener.
                #[rust = "rama::tcp::server::TcpListener::bind_address"]
                fn listen(address: String) {
                    Object::new(Listener {
                        extensions: Default::default(),
                        traffic: Default::default(),
                        declaration: diagnostics
                            .declaration(format!("HTTP listener {address} requires serve")),
                        address,
                        #[cfg(feature = "tls")]
                        capture_client_hello: false,
                        capture_http2: false,
                        watched_bundle: None,
                        identity: None,
                    })
                }

                /// Create a router. Unmatched requests return 404.
                #[rust = "rama::http::service::web::Router::new"]
                fn router() {
                    Object::new(HttpService(ServiceKind::Router(Vec::new())))
                }

                /// Serve a fixed HTTP status.
                #[rust = "rama::http::StatusCode::from_u16"]
                fn status(code: u64) {
                    let code = u16::try_from(code)
                        .ok()
                        .and_then(|n| StatusCode::from_u16(n).ok())
                        .unwrap_or_else(|| {
                            invalid_status.error_at("status", "invalid HTTP status code");
                            StatusCode::INTERNAL_SERVER_ERROR
                        });
                    Object::new(HttpService(ServiceKind::Status(code)))
                }

                /// Serve one file. Infer Content-Type from its extension, falling back to application/octet-stream.
                #[rust = "rama::http::service::fs::ServeFile::new"]
                fn file(path: String) {
                    single_file(file_base.join(path), None)
                }

                /// Serve one file with an explicit Content-Type.
                #[rust = "rama::http::service::fs::ServeFile::new_with_mime"]
                fn file_with_mime(path: String, mime: String) {
                    single_file(mime_base.join(path), Some(mime))
                }

                /// Serve a directory with Rama's default symlink policy.
                #[rust = "rama::http::service::fs::ServeDir::new"]
                fn files(path: String) {
                    let path = base.join(path);
                    HttpService::build(move |_| {
                        if !path.is_dir() {
                            return Err(format!("missing directory {}", path.display()).into());
                        }
                        Ok(boxed(ServeDir::new(&path)))
                    })
                }

                /// Return 403 for unknown or excluded client addresses.
                #[rust = "rama::net::client_ip::client_ip"]
                fn allow_clients(networks: Object<Networks>) {
                    Object::new(HttpLayer(Box::new(move |_, inner| {
                        let networks = networks.0.clone();
                        Ok(boxed(service_fn(move |req: Request| {
                            let inner = inner.clone();
                            let allowed = req.client_ip().is_some_and(|ip| networks.contains(ip));
                            async move {
                                if allowed {
                                    inner.serve(req).await
                                } else {
                                    Ok(StatusCode::FORBIDDEN.into_response())
                                }
                            }
                        })))
                    })))
                }

                /// Trace requests and responses.
                #[rust = "rama::http::layer::trace::TraceLayer::new_for_http"]
                fn trace() {
                    Object::new(HttpLayer(Box::new(|_, inner| {
                        let traced = Arc::new(
                            crate::layer::trace::TraceLayer::new_for_http().into_layer(inner),
                        );
                        Ok(boxed(service_fn(move |req: Request| {
                            let svc = traced.clone();
                            async move { Ok(svc.serve(req).await?.into_response()) }
                        })))
                    })))
                }

                #[cfg(feature = "compression")]
                /// Compress eligible responses.
                #[rust = "rama::http::layer::compression::CompressionLayer::new"]
                fn compression() {
                    Object::new(HttpLayer(Box::new(|_, inner| {
                        let compressed = Arc::new(
                            crate::layer::compression::CompressionLayer::new().into_layer(inner),
                        );
                        Ok(boxed(service_fn(move |req: Request| {
                            let svc = compressed.clone();
                            async move { Ok(svc.serve(req).await?.into_response()) }
                        })))
                    })))
                }
            })
        },
    )
}

impl AsMut<Traffic> for Listener {
    fn as_mut(&mut self) -> &mut Traffic {
        &mut self.traffic
    }
}
