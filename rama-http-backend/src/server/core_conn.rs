use super::HttpServeResult;
use rama_core::error::BoxError;
use rama_http_core::server::conn::auto::Builder as AutoBuilder;
use rama_http_core::server::conn::http1::Builder as Http1Builder;
use rama_http_core::server::conn::http2::Builder as Http2Builder;
use rama_net::conn::is_connection_error;
use std::error::Error;

/// A utility trait to allow any of the http-core server builders to be used
/// in the same way to (http) serve a connection.
pub trait HttpCoreConnServer: Send + Sync + private::Sealed + 'static {}

impl HttpCoreConnServer for Http1Builder {}

impl HttpCoreConnServer for Http2Builder {}

impl HttpCoreConnServer for AutoBuilder {}

/// A utility function to map boxed, potentially http-core errors, to our own error type.
pub(crate) fn map_boxed_http_core_result(result: Result<(), BoxError>) -> HttpServeResult {
    match result {
        Ok(_) => Ok(()),
        Err(err) => match err.downcast::<rama_http_core::Error>() {
            Ok(err) => map_http_core_err_to_result(*err),
            Err(err) => match err.downcast::<std::io::Error>() {
                Ok(err) => {
                    if is_connection_error(&err) {
                        Ok(())
                    } else {
                        Err(err.into())
                    }
                }
                Err(err) => Err(err),
            },
        },
    }
}

/// A utility function to map http-core errors to our own error type.
fn map_http_core_result(result: rama_http_core::Result<()>) -> HttpServeResult {
    match result {
        Ok(_) => Ok(()),
        Err(err) => map_http_core_err_to_result(err),
    }
}

/// A utility function to map http-core errors to our own error type.
fn map_http_core_err_to_result(err: rama_http_core::Error) -> HttpServeResult {
    if err.is_canceled() || err.is_closed() {
        return Ok(());
    }

    if let Some(source_err) = err.source() {
        if let Some(h2_err) = source_err.downcast_ref::<rama_http_core::h2::Error>() {
            if h2_err.is_go_away() || h2_err.is_io() {
                return Ok(());
            }
        } else if let Some(io_err) = source_err.downcast_ref::<std::io::Error>()
            && is_connection_error(io_err)
        {
            return Ok(());
        }
    }

    Err(err.into())
}

pub(super) use private::serve_auto;

mod private {
    use super::{map_boxed_http_core_result, map_http_core_result};
    use crate::server::HttpServeResult;

    use rama_core::Service;
    use rama_core::extensions::ExtensionsRef;
    use rama_core::graceful::{Cause, Scope};
    use rama_core::io::Io;
    use rama_core::telemetry::tracing;
    use rama_http::service::web::response::IntoResponse;
    use rama_http_core::service::RamaHttpService;
    use rama_http_types::Request;

    use std::convert::Infallible;
    use std::{pin::pin, task::Poll};
    use tokio::{select, sync::oneshot};

    pub trait Sealed {
        fn http_core_serve_connection<IO, S, Response>(
            &self,
            io: IO,
            service: S,
            scope: Scope,
        ) -> impl Future<Output = HttpServeResult> + Send + '_
        where
            IO: Io + ExtensionsRef,
            S: Service<Request, Output = Response, Error = Infallible> + Clone,
            Response: IntoResponse + Send + 'static;
    }

    /// Serves until the graceful phase, drains, and drops the connection at the hard phase.
    macro_rules! serve_scoped {
        ($conn:ident, $scope:ident, $map:ident, $waiting:expr) => {{
            select! {
                () = $scope.cancelled() => {
                    tracing::trace!("graceful phase: draining the connection");
                    // An accepted socket belongs to the old worker even if it is
                    // still detecting the protocol. Keep the original header
                    // timeout and scope deadline. Idle keep-alives skip this wait.
                    if matches!($scope.cause(), Some(Cause::Handoff)) && $waiting {
                        let first = std::future::poll_fn(|cx| {
                            match $conn.as_mut().poll(cx) {
                                Poll::Ready(result) => Poll::Ready(Some(result)),
                                Poll::Pending if !$waiting => Poll::Ready(None),
                                Poll::Pending => Poll::Pending,
                            }
                        });
                        select! {
                            biased;
                            () = $scope.aborted() => return Ok(()),
                            result = first => if let Some(result) = result {
                                return $map(result);
                            },
                        }
                    }
                    $conn.as_mut().graceful_shutdown();
                }
                result = $conn.as_mut() => {
                    tracing::trace!("connection finished");
                    return $map(result);
                }
            }
            select! {
                result = $conn.as_mut() => {
                    tracing::trace!("connection finished after draining");
                    $map(result)
                }
                () = $scope.aborted() => {
                    tracing::debug!(cause = ?$scope.abort_cause(), "hard phase: dropping the connection");
                    Ok(())
                }
            }
        }};
    }

    /// Waits until the transport an upgrade handed out closes, so the layers serving this
    /// connection, such as a concurrency limit, keep their resources while it lives.
    async fn upgrade_closed(released: oneshot::Receiver<()>, scope: &Scope) {
        select! {
            _ = released => {}
            () = scope.aborted() => {}
        }
    }

    impl Sealed for super::Http1Builder {
        #[inline]
        async fn http_core_serve_connection<IO, S, Response>(
            &self,
            io: IO,
            service: S,
            scope: Scope,
        ) -> HttpServeResult
        where
            IO: Io + ExtensionsRef,
            S: Service<Request, Output = Response, Error = Infallible> + Clone,
            Response: IntoResponse + Send + 'static,
        {
            let service = RamaHttpService::new(service);
            let stream = Box::pin(io);
            let (guard, released) = oneshot::channel::<()>();
            // Boxed so the connection's state is freed once it ends,
            // not kept for as long as an upgraded transport lives.
            let result = Box::pin(async {
                let mut conn = pin!(
                    self.serve_connection(stream, service)
                        .with_upgrades()
                        .with_upgrade_guard(guard)
                );
                serve_scoped!(
                    conn,
                    scope,
                    map_http_core_result,
                    conn.awaiting_first_request()
                )
            })
            .await;
            upgrade_closed(released, &scope).await;
            result
        }
    }

    impl Sealed for super::Http2Builder {
        #[inline]
        async fn http_core_serve_connection<IO, S, Response>(
            &self,
            io: IO,
            service: S,
            scope: Scope,
        ) -> HttpServeResult
        where
            IO: Io + ExtensionsRef,
            S: Service<Request, Output = Response, Error = Infallible> + Clone,
            Response: IntoResponse + Send + 'static,
        {
            let service = RamaHttpService::new(service);
            let stream = Box::pin(io);
            let mut conn = pin!(self.serve_connection(stream, service));
            // HTTP/2 announces the last admitted stream through GOAWAY.
            // There is no single initial HTTP/1 head to wait for here.
            serve_scoped!(conn, scope, map_http_core_result, false)
        }
    }

    impl Sealed for super::AutoBuilder {
        #[inline]
        async fn http_core_serve_connection<IO, S, Response>(
            &self,
            io: IO,
            service: S,
            scope: Scope,
        ) -> HttpServeResult
        where
            IO: Io + ExtensionsRef,
            S: Service<Request, Output = Response, Error = Infallible> + Clone,
            Response: IntoResponse + Send + 'static,
        {
            serve_auto(io, service, scope, |stream, service| {
                self.serve_connection_with_upgrades(stream, service)
            })
            .await
        }
    }

    pub(crate) async fn serve_auto<'a, IO, S, Response>(
        io: IO,
        service: S,
        scope: Scope,
        connect: impl FnOnce(
            std::pin::Pin<Box<IO>>,
            RamaHttpService<S>,
        ) -> rama_http_core::server::conn::auto::UpgradeableConnection<
            'a,
            std::pin::Pin<Box<IO>>,
            RamaHttpService<S>,
        > + Send,
    ) -> HttpServeResult
    where
        IO: Io + ExtensionsRef,
        S: Service<Request, Output = Response, Error = Infallible> + Clone,
        Response: IntoResponse + Send + 'static,
    {
        let service = RamaHttpService::new(service);
        let stream = Box::pin(io);
        let (guard, released) = oneshot::channel::<()>();
        // Boxed so the connection's state is freed once it ends,
        // not kept for as long as an upgraded transport lives.
        let result = Box::pin(async {
            let conn = connect(stream, service);
            let mut conn = pin!(conn.with_upgrade_guard(guard));
            serve_scoped!(
                conn,
                scope,
                map_boxed_http_core_result,
                conn.awaiting_first_request()
            )
        })
        .await;
        upgrade_closed(released, &scope).await;
        result
    }
}
