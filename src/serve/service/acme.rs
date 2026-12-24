//! Share a managed certificate across HTTPS listeners.

use crate::{
    Layer, Service,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
    io::{PeekIoProvider, peek::PeekMapped},
    net::tls::ApplicationProtocol,
    tls::{
        acme::{Credential, Identity},
        boring::server::{TlsAcceptorLayer, TlsAcceptorService},
        server::{
            ServerAuthData, TlsClientHelloPrefixedIo, TlsServerConfig, peek_client_hello_from_input,
        },
    },
};
use arc_swap::ArcSwapOption;
use std::sync::Arc;

type Replay<I> = PeekMapped<I, TlsClientHelloPrefixedIo<<I as PeekIoProvider>::PeekIo>>;

struct Generation<S> {
    credential: Arc<Credential>,
    service: TlsAcceptorService<S>,
}

/// Reuse the native TLS acceptor until the issuer publishes a new generation.
/// Only peek a ClientHello during the short TLS-ALPN-01 validation interval.
pub struct ManagedTls<S> {
    id: Identity,
    inner: S,
    capture: bool,
    generation: ArcSwapOption<Generation<S>>,
}

impl<S: Clone> ManagedTls<S> {
    pub fn new(id: Identity, inner: S) -> Self {
        Self {
            id,
            inner,
            capture: false,
            generation: ArcSwapOption::empty(),
        }
    }

    #[must_use]
    pub fn with_store_client_hello(mut self, enabled: bool) -> Self {
        self.capture = enabled;
        self
    }

    fn generation(&self) -> Result<Arc<Generation<S>>, BoxError> {
        let generation = self.generation.load();
        let credential = self
            .id
            .current()
            .context("no valid managed TLS certificate")?;
        if let Some(active) = generation.as_ref()
            && Arc::ptr_eq(&active.credential, &credential)
        {
            return Ok(active.clone());
        }
        let service = TlsAcceptorLayer::new(config(&credential).with_alpn_http_auto())
            .with_store_client_hello(self.capture)
            .into_layer(self.inner.clone());
        let next = Arc::new(Generation {
            credential,
            service,
        });
        self.generation.store(Some(next.clone()));
        Ok(next)
    }
}

fn config(credential: &Credential) -> TlsServerConfig {
    TlsServerConfig::new().with_single_cert(ServerAuthData::new(
        credential.chain.clone(),
        credential.key.clone_key().into(),
    ))
}

#[derive(Clone)]
struct Handshake;

impl<I: Send + 'static> Service<I> for Handshake {
    type Output = ();
    type Error = std::convert::Infallible;

    async fn serve(&self, _: I) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl<I, S> Service<I> for ManagedTls<S>
where
    I: PeekIoProvider<PeekIo: Unpin, PeekEgressIo: Unpin> + Send + 'static,
    S: Clone + Send + Sync + 'static,
    TlsAcceptorService<S>: Service<I, Output = (), Error = BoxError>
        + Service<Replay<I>, Output = (), Error = BoxError>,
    TlsAcceptorService<Handshake>: Service<Replay<I>, Output = (), Error = BoxError>,
{
    type Output = ();
    type Error = BoxError;

    async fn serve(&self, input: I) -> Result<(), BoxError> {
        if !self.id.validating_tls() {
            return self.generation()?.service.serve(input).await;
        }
        let (input, hello) = peek_client_hello_from_input(input).await?;
        let hello = hello.context("missing TLS ClientHello")?;
        let protocols = hello.ext_alpn().unwrap_or_default();
        if !protocols.contains(&ApplicationProtocol::ACME_TLS) {
            return self.generation()?.service.serve(input).await;
        }
        if protocols.len() != 1 {
            return Err(BoxError::from_static_str(
                "ACME requires an exclusive ALPN offer",
            ));
        }
        let name = hello.ext_server_domain().context("missing ACME SNI")?;
        let cert = self
            .id
            .tls_challenge(name.as_str())
            .context("no active challenge for this name")?;
        let tls = config(&cert).with_alpn([ApplicationProtocol::ACME_TLS].into_iter().collect());
        TlsAcceptorLayer::new(tls)
            .into_layer(Handshake)
            .serve(input)
            .await
    }
}

#[cfg(feature = "roto")]
use crate::{graceful::WeakScope, tls::acme::roto::Managed};

/// Start a configured worker on the host's scope with a pooled HTTPS client.
#[cfg(feature = "roto")]
pub async fn maintain(managed: Arc<Managed>, worker: WeakScope) {
    let client = crate::http::client::EasyHttpWebClient::connector_builder(worker.clone())
        .with_default_transport_connector()
        .with_default_dns_connector()
        .without_proxy_support()
        .with_tls_support_using_boringssl(managed.tls.clone())
        .with_default_http_connector()
        .with_default_connection_pool()
        .build_client();
    managed.run(worker, client).await;
}
