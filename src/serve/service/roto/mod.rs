//! Composable HTTP services for applications hosting Rama Roto.

pub mod startup;

mod settings;
mod standalone;
mod upstream;

pub use standalone::Services;

pub(crate) use standalone::register_standalone;

pub use upstream::register_upstreams;

use super::{echo::EchoServiceBuilder, ip::IpServiceBuilder};
use crate::{
    Service,
    error::BoxError,
    graceful::WeakScope,
    http::{Request, roto::HttpService, service::web::response::IntoResponse},
    roto::{Library, Object},
    service::service_fn,
    tcp::{proxy::TcpBalancer, roto::Pool},
};
use std::sync::Arc;

/// Register the built-in services in a host that already registered HTTP.
pub fn register(lib: &mut Library, scope: WeakScope) -> Result<(), BoxError> {
    lib.module(
        "serve",
        "Compose built-in services or start a standalone listener.",
        |m| {
            crate::roto::functions!(m, {
                /// Return the client address as text, JSON or HTML based on the request.
                #[rust = "rama::serve::service::ip::IpServiceBuilder::endpoint"]
                fn ip_endpoint() {
                    HttpService::native(IpServiceBuilder::http().endpoint())
                }

                /// Private Prometheus worker counters for handoffs, rollback and watched TLS bundles.
                #[rust = "rama::serve::service::metrics::worker"]
                fn metrics() {
                    HttpService::native(service_fn(|_: Request| {
                        std::future::ready(Ok(super::metrics::worker()))
                    }))
                }

                /// Inspect HTTP requests on a diagnostic route. Keep access private.
                #[rust = "rama::serve::service::echo::EchoServiceBuilder::build_http"]
                fn echo_endpoint() {
                    let svc = Arc::new(EchoServiceBuilder::new().build_http(scope.clone()));
                    HttpService::native(service_fn(move |req: Request| {
                        let svc = svc.clone();
                        async move { Ok(svc.serve(req).await?.into_response()) }
                    }))
                }
            })
        },
    )
}

/// Resolve one native pool per script object across all listener routes.
#[derive(Default)]
pub struct Pools(Vec<(Object<Pool>, Arc<TcpBalancer>)>);

impl Pools {
    pub async fn resolve(
        &mut self,
        pool: Object<Pool>,
        scope: &WeakScope,
    ) -> Result<Arc<TcpBalancer>, BoxError> {
        if let Some((_, service)) = self.0.iter().find(|(existing, _)| existing == &pool) {
            return Ok(service.clone());
        }
        let service = Arc::new(pool.build(scope.clone()).await?);
        self.0.push((pool, service.clone()));
        Ok(service)
    }
}
