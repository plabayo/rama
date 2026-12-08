use std::time::Duration;

use rama::{
    Layer, Service,
    error::{BoxError, ErrorContext as _, ErrorExt as _},
    extensions::{self, ExtensionsRef},
    graceful::WeakScope,
    io::{BridgeIo, Io},
    net::{address::Host, client::ConnectorTarget, proxy::IoForwardService, tls::ServerName},
    telemetry::tracing,
    tls::{
        boring::{
            TlsStream,
            proxy::{
                HandshakeRelayClassification, TlsMitmRelayErrorDirection, TlsMitmRelayErrorKind,
                TlsMitmRelayService, cert_issuer::BoringMitmCertIssuer,
            },
        },
        server::InputWithClientHello,
    },
};

use crate::policy::DomainExclusionList;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PolicyKey {
    Sni(ServerName),
    Target(Host),
}

type Cache = moka::sync::Cache<PolicyKey, ()>;

#[derive(Debug, Clone)]
pub struct TlsMitmRelayPolicyLayer<F = IoForwardService> {
    cache: Cache,
    excluded_domains: DomainExclusionList,
    fallback: F,
}

impl TlsMitmRelayPolicyLayer {
    /// Build a [`TlsMitmRelayPolicyLayer`] whose default fallback relay
    /// observes graceful shutdown via the given [`WeakScope`].
    #[must_use]
    pub fn new(scope: WeakScope) -> Self {
        let cache = moka::sync::CacheBuilder::new(4096)
            .time_to_live(Duration::from_mins(5))
            .build();
        let excluded_domains = DomainExclusionList::default();
        Self {
            cache,
            excluded_domains,
            fallback: IoForwardService::new(scope),
        }
    }

    pub fn with_excluded_domains(mut self, excluded_domains: DomainExclusionList) -> Self {
        self.excluded_domains = excluded_domains;
        self
    }

    pub fn with_fallback<F>(self, fallback: F) -> TlsMitmRelayPolicyLayer<F> {
        TlsMitmRelayPolicyLayer {
            cache: self.cache,
            excluded_domains: self.excluded_domains,
            fallback,
        }
    }
}

impl<Issuer, Inner, F: Clone> Layer<TlsMitmRelayService<Issuer, Inner>>
    for TlsMitmRelayPolicyLayer<F>
{
    type Service = TlsMitmRelayPolicyService<Issuer, Inner, F>;

    fn layer(&self, tls_relay: TlsMitmRelayService<Issuer, Inner>) -> Self::Service {
        let Self {
            cache,
            excluded_domains,
            fallback,
        } = self;

        Self::Service {
            cache: cache.clone(),
            excluded_domains: excluded_domains.clone(),
            fallback: fallback.clone(),
            tls_relay,
        }
    }

    fn into_layer(self, tls_relay: TlsMitmRelayService<Issuer, Inner>) -> Self::Service {
        let Self {
            cache,
            excluded_domains,
            fallback,
        } = self;

        Self::Service {
            cache,
            excluded_domains,
            fallback,
            tls_relay,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TlsMitmRelayPolicyService<Issuer, Inner, F = IoForwardService> {
    cache: Cache,
    excluded_domains: DomainExclusionList,
    fallback: F,
    tls_relay: TlsMitmRelayService<Issuer, Inner>,
}

impl<Issuer, Inner, F, Ingress, Egress> Service<InputWithClientHello<BridgeIo<Ingress, Egress>>>
    for TlsMitmRelayPolicyService<Issuer, Inner, F>
where
    Issuer: BoringMitmCertIssuer<Error: Into<BoxError>>,
    Inner: Service<BridgeIo<TlsStream<Ingress>, TlsStream<Egress>>, Output = (), Error: Into<BoxError>>,
    F: Service<BridgeIo<Ingress, Egress>, Output = (), Error: Into<BoxError>>,
    Ingress: Io + Unpin + extensions::ExtensionsRef,
    Egress: Io + Unpin + extensions::ExtensionsRef,
{
    type Output = ();
    type Error = BoxError;

    async fn serve(
        &self,
        InputWithClientHello {
            input: bridge_io,
            client_hello,
        }: InputWithClientHello<BridgeIo<Ingress, Egress>>,
    ) -> Result<Self::Output, Self::Error> {
        if let Some(server_name) = client_hello.ext_server_name().cloned() {
            if server_name
                .as_domain()
                .is_some_and(|domain| self.excluded_domains.is_excluded(domain))
            {
                tracing::debug!(
                    %server_name,
                    "serving via fallback IO due to exclusion list"
                );
                let server_name = server_name.clone();
                return self
                    .fallback
                    .serve(bridge_io)
                    .await
                    .context("serve via fallback IO (skip TLS due to present in exclusion list)")
                    .context_field("sni", server_name);
            }

            if self
                .cache
                .get(&PolicyKey::Sni(server_name.clone()))
                .is_some()
            {
                tracing::debug!(
                    %server_name,
                    "serving via fallback IO due to cached SNI exception"
                );
                return self
                    .fallback
                    .serve(bridge_io)
                    .await
                    .context("serve via fallback IO (skip TLS due to cached exception)")
                    .context_field("sni", server_name);
            }
        }

        if let Some(target) = bridge_io
            .extensions()
            .get_ref::<ConnectorTarget>()
            .map(|target| target.as_authority().into_owned())
            && self
                .cache
                .get(&PolicyKey::Target(target.host.clone()))
                .is_some()
        {
            tracing::debug!(
                %target,
                "serving via fallback IO due to cached connector exception"
            );
            return self
                .fallback
                .serve(bridge_io)
                .await
                .context("serve via fallback IO (skip TLS due to cached exception)")
                .context_field("connector_target", target);
        }

        if let Err(err) = self
            .tls_relay
            .serve(InputWithClientHello {
                input: bridge_io,
                client_hello,
            })
            .await
        {
            if matches!(
                err.kind(),
                TlsMitmRelayErrorKind::Handshake {
                    classification: HandshakeRelayClassification::CertTrust,
                    direction: TlsMitmRelayErrorDirection::Ingress,
                }
            ) {
                if let Some(sni) = err.sni().cloned() {
                    tracing::debug!(
                        %sni,
                        "adding SNI exception after certificate trust failure"
                    );
                    self.cache.insert(PolicyKey::Sni(sni), ());
                }
                if let Some(target) = err.connector_target() {
                    tracing::debug!(
                        %target,
                        "adding connector exception after certificate trust failure"
                    );
                    self.cache
                        .insert(PolicyKey::Target(target.host.clone()), ());
                }
            }
            return Err(err.context("serve via tls relay"));
        }

        Ok(())
    }
}
