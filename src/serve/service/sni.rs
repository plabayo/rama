//! Route TLS without terminating it or losing the peeked ClientHello.

use crate::{
    Service,
    error::BoxError,
    extensions::ExtensionsRef,
    io::Io,
    net::{
        address::{Domain, DomainTrie},
        stream::SocketInfo,
    },
    tcp::proxy::TcpBalancer,
    tls::server::{MalformedTlsPolicy, SniRequest, SniRouter},
};
use std::sync::Arc;

/// An exact or wildcard name selects a pool. Valid unmatched names use the fallback.
pub struct SniBalancer {
    routes: DomainTrie<Arc<TcpBalancer>>,
    fallback: Arc<TcpBalancer>,
}

impl SniBalancer {
    pub fn new(fallback: Arc<TcpBalancer>) -> Self {
        Self {
            routes: DomainTrie::new(),
            fallback,
        }
    }

    pub fn insert(&mut self, name: Domain, pool: Arc<TcpBalancer>) {
        self.routes.insert_domain(name, pool);
    }

    /// Reject malformed or non-TLS input. No TLS identity is required here.
    pub fn into_service(self) -> SniRouter<Arc<Self>> {
        SniRouter::new(Arc::new(self)).with_malformed_tls_policy(MalformedTlsPolicy::Reject)
    }
}

impl<I: Io + ExtensionsRef + Unpin> Service<SniRequest<I>> for SniBalancer {
    type Output = ();

    type Error = BoxError;

    async fn serve(&self, req: SniRequest<I>) -> Result<(), BoxError> {
        let service = req
            .sni_domain()
            .and_then(|name| self.routes.get_value(name))
            .unwrap_or(&self.fallback);
        let addresses =
            SocketInfo::ingress(req.extensions()).map(|s| (s.peer_addr(), s.local_addr()));
        service.forward(req.stream, addresses).await
    }
}
