//! Fixed-script FastCGI services for trusted startup programs.

use crate::{FastCgiHttpClient, FastCgiTcpConnector};
use rama_core::{
    Service,
    error::{BoxError, BoxErrorExt as _},
    service::service_fn,
    telemetry::tracing,
};
use rama_http::{
    Request, Response, StatusCode, roto::HttpService, service::web::response::IntoResponse,
};
use rama_roto::Library;
use std::{path::Path, sync::Arc};

fn gateway(
    svc: impl Service<Request, Output = Response, Error = BoxError>,
) -> rama_http::roto::Endpoint {
    let svc = Arc::new(svc);
    rama_http::roto::Endpoint::new(service_fn(move |req: Request| {
        let svc = svc.clone();
        async move {
            Ok(svc.serve(req).await.unwrap_or_else(|error| {
                tracing::warn!(%error,"FastCGI request failed");
                StatusCode::BAD_GATEWAY.into_response()
            }))
        }
    }))
}

pub fn register(lib: &mut Library) -> Result<(), BoxError> {
    rama_roto::module!(
        lib,
        fastcgi,
        "Forward HTTP requests to a PHP application over FastCGI.",
        {
            /// Forward to a fixed PHP script via host:port or an absolute Unix socket path.
            #[rust = "rama::gateway::fastcgi::FastCgiTcpConnector::php_fpm"]
            fn php_fpm(target: String, script: String) {
                HttpService::build(move |_| {
                    if !script.starts_with('/') && !Path::new(&script).is_absolute() {
                        return Err(BoxError::from_static_str(
                            "PHP script path must be absolute",
                        ));
                    }

                    #[cfg(unix)]
                    if target.starts_with('/') {
                        return Ok(gateway(FastCgiHttpClient::new(
                            crate::FastCgiUnixConnector::php_fpm(&target, &script),
                        )));
                    }
                    Ok(gateway(FastCgiHttpClient::new(
                        FastCgiTcpConnector::php_fpm(target.parse()?, &script),
                    )))
                })
            }
        }
    )
}
