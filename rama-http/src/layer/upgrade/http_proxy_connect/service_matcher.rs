use std::convert::Infallible;

use crate::{
    Request, Response,
    layer::{
        upgrade::mitm::HttpUpgradeMitmRelayExtensions, validate_request::AdmittedRequestAuthority,
    },
};
use rama_core::{
    extensions::ExtensionsRef,
    graceful::WeakScope,
    matcher::service::{ServiceMatch, ServiceMatcher},
    telemetry::tracing,
};
use rama_http_types::proxy::is_req_http_proxy_connect;
use rama_net::{
    client::ConnectorTarget,
    proxy::IoForwardService,
    user::{ProxyCredential, credentials::DpiProxyCredential},
};

#[derive(Debug, Clone)]
/// Select a relay for an ordinary HTTP proxy CONNECT followed by a successful
/// upstream response. With
/// [`BoundAuthority::with_proxy_connect`](crate::layer::validate_request::BoundAuthority::with_proxy_connect),
/// the matcher copies the [`AdmittedRequestAuthority`]'s tunnel destination
/// into the upgraded ingress as a [`ConnectorTarget`].
pub struct HttpProxyConnectRelayServiceRequestMatcher<S = IoForwardService> {
    relay_svc: S,
}

impl Default for HttpProxyConnectRelayServiceRequestMatcher {
    fn default() -> Self {
        Self {
            relay_svc: IoForwardService::default(),
        }
    }
}

impl HttpProxyConnectRelayServiceRequestMatcher {
    /// Create a [`HttpProxyConnectRelayServiceRequestMatcher`] whose default
    /// fallback relay observes graceful shutdown via the given [`WeakScope`].
    ///
    /// Prefer this over [`Self::default`] when you have a scope available
    /// — it lets the proxy connect bridges unwind cleanly on shutdown.
    #[must_use]
    pub fn default_with_scope(scope: impl Into<WeakScope>) -> Self {
        let scope = scope.into();
        Self {
            relay_svc: IoForwardService::new(scope),
        }
    }
}

impl<S> HttpProxyConnectRelayServiceRequestMatcher<S> {
    #[inline(always)]
    #[must_use]
    /// Create a new [`HttpProxyConnectRelayServiceRequestMatcher`].
    pub fn new(relay_svc: S) -> Self {
        Self { relay_svc }
    }
}

impl<S, Body> ServiceMatcher<Request<Body>> for HttpProxyConnectRelayServiceRequestMatcher<S>
where
    S: Clone + Send + Sync + 'static,
    Body: Send + 'static,
{
    type Service = HttpProxyConnectRelayServiceResponseMatcher<S>;
    type Error = Infallible;
    type ModifiedInput = Request<Body>;

    async fn match_service(
        &self,
        req: Request<Body>,
    ) -> Result<ServiceMatch<Self::ModifiedInput, Self::Service>, Self::Error> {
        let Self { relay_svc } = self;

        let mut svc_match = ServiceMatch {
            service: None,
            input: req,
        };

        if !is_req_http_proxy_connect(&svc_match.input) {
            tracing::debug!(
                "no req http proxy connect match: target = {:?}; http version = {:?}; method = {:?}; uri = {:?}",
                svc_match.input.extensions().get_ref::<ConnectorTarget>(),
                svc_match.input.version(),
                svc_match.input.method(),
                svc_match.input.uri(),
            );
            return Ok(svc_match);
        }

        tracing::debug!(
            "http proxy connect match: target = {:?}; http version = {:?}; method = {:?}; uri = {:?}",
            svc_match.input.extensions().get_ref::<ConnectorTarget>(),
            svc_match.input.version(),
            svc_match.input.method(),
            svc_match.input.uri(),
        );

        select_tunnel_target(&svc_match.input);
        svc_match.service = Some(HttpProxyConnectRelayServiceResponseMatcher {
            relay_svc: relay_svc.clone(),
        });

        Ok(svc_match)
    }

    async fn into_match_service(
        self,
        req: Request<Body>,
    ) -> Result<ServiceMatch<Self::ModifiedInput, Self::Service>, Self::Error> {
        let Self { relay_svc } = self;

        let mut svc_match = ServiceMatch {
            service: None,
            input: req,
        };

        if !is_req_http_proxy_connect(&svc_match.input) {
            tracing::debug!(
                "no req http proxy connect match: target = {:?}; http version = {:?}; method = {:?}; uri = {:?}",
                svc_match.input.extensions().get_ref::<ConnectorTarget>(),
                svc_match.input.version(),
                svc_match.input.method(),
                svc_match.input.request_uri(),
            );
            return Ok(svc_match);
        }

        tracing::debug!(
            "http proxy connect match: target = {:?}; http version = {:?}; method = {:?}; uri = {:?}",
            svc_match.input.extensions().get_ref::<ConnectorTarget>(),
            svc_match.input.version(),
            svc_match.input.method(),
            svc_match.input.request_uri(),
        );

        select_tunnel_target(&svc_match.input);
        svc_match.service = Some(HttpProxyConnectRelayServiceResponseMatcher { relay_svc });

        Ok(svc_match)
    }
}

fn select_tunnel_target<B>(request: &Request<B>) {
    if let Some(target) = request
        .extensions()
        .get_ref::<AdmittedRequestAuthority>()
        .and_then(AdmittedRequestAuthority::connect_target)
    {
        request
            .extensions()
            .self_get_ref_or_insert(HttpUpgradeMitmRelayExtensions::default)
            .0
            .insert(ConnectorTarget::Authority(target.clone()));
    }
}

#[derive(Debug, Clone)]
/// Created by [`HttpProxyConnectRelayServiceRequestMatcher`] for a valid http proxy connect
/// request match, this response matcher half ensures the returned status code is successfull.
pub struct HttpProxyConnectRelayServiceResponseMatcher<S> {
    relay_svc: S,
}

impl<S, Body> ServiceMatcher<Response<Body>> for HttpProxyConnectRelayServiceResponseMatcher<S>
where
    S: Clone + Send + Sync + 'static,
    Body: Send + 'static,
{
    type Service = S;
    type Error = Infallible;
    type ModifiedInput = Response<Body>;

    async fn match_service(
        &self,
        res: Response<Body>,
    ) -> Result<ServiceMatch<Self::ModifiedInput, Self::Service>, Self::Error> {
        let Self { relay_svc } = self;

        let mut svc_match = ServiceMatch {
            service: None,
            input: res,
        };

        if !svc_match.input.status().is_success() {
            tracing::debug!(
                "no res http proxy connect match: target = {:?}; http version = {:?}",
                svc_match.input.extensions().get_ref::<ConnectorTarget>(),
                svc_match.input.version(),
            );
            return Ok(svc_match);
        }

        let proxy_target = svc_match.input.extensions().get_ref::<ConnectorTarget>();
        let proxy_credential_info =
            svc_match
                .input
                .extensions()
                .get_ref()
                .map(|DpiProxyCredential(c)| match c {
                    ProxyCredential::Basic(user_pass) => ("basic", user_pass.username()),
                    ProxyCredential::Bearer(_) => ("bearer", "***"),
                });
        tracing::debug!(
            "response matched by (HTTP) proxy request: proxy target = {proxy_target:?}; credials = {proxy_credential_info:?}"
        );

        svc_match.service = Some(relay_svc.clone());

        Ok(svc_match)
    }

    async fn into_match_service(
        self,
        res: Response<Body>,
    ) -> Result<ServiceMatch<Self::ModifiedInput, Self::Service>, Self::Error> {
        let Self { relay_svc } = self;

        let mut svc_match = ServiceMatch {
            service: None,
            input: res,
        };

        if !svc_match.input.status().is_success() {
            tracing::debug!(
                "no res http proxy connect match: target = {:?}; http version = {:?}",
                svc_match.input.extensions().get_ref::<ConnectorTarget>(),
                svc_match.input.version(),
            );
            return Ok(svc_match);
        }

        let proxy_target = svc_match.input.extensions().get_ref::<ConnectorTarget>();
        let proxy_credential_info =
            svc_match
                .input
                .extensions()
                .get_ref()
                .map(|DpiProxyCredential(c)| match c {
                    ProxyCredential::Basic(user_pass) => ("basic", user_pass.username()),
                    ProxyCredential::Bearer(_) => ("bearer", "***"),
                });
        tracing::debug!(
            "response matched by (HTTP) proxy request: proxy target = {proxy_target:?}; credials = {proxy_credential_info:?}"
        );

        svc_match.service = Some(relay_svc);

        Ok(svc_match)
    }
}
