use rama_core::{
    error::BoxError,
    extensions::ExtensionsRef,
    io::{Bridge, BridgeIo},
};

use crate::{
    Method, Request, Response, StatusCode, Version,
    io::upgrade::{OnUpgrade, UpgradeSelection, Upgraded},
    layer::remove_header::{HopByHopHeaderContext, sanitize_hop_by_hop_response},
};

use super::HttpUpgradeMitmRelayExtensions;

/// Owns upgrade selection until an HTTP relay has its final response.
///
/// Create one dispatch per exchange before passing the request through
/// upgrade middleware. Finalize it before sending the response. The selected middleware gets the original
/// ingress receiver, which resolves only once the transport emits the
/// accepted upgrade. If no middleware has claimed either stream, the relay
/// receives an exclusive pair for its fallback. Dropping this value cancels
/// reservations, even if an intermediate response's extensions survive.
pub struct UpgradeDispatch {
    selection: UpgradeSelection,
    ingress_extensions: HttpUpgradeMitmRelayExtensions,
    connect: bool,
    http1: Option<HopByHopHeaderContext>,
}

impl UpgradeDispatch {
    /// Enable response-local selection for a request with an ingress upgrade.
    #[must_use]
    pub fn begin<B>(request: &Request<B>) -> Option<Self> {
        let extensions = request.extensions();
        let selection = UpgradeSelection::begin(extensions)?;
        let connect = *request.method() == Method::CONNECT;
        let http1 = (!connect && request.version() == Version::HTTP_11)
            .then(|| HopByHopHeaderContext::capture(request.headers(), request.version()));
        let ingress_extensions = extensions
            .self_get_ref_or_insert(HttpUpgradeMitmRelayExtensions::default)
            .clone();
        Some(Self {
            selection,
            ingress_extensions,
            connect,
            http1,
        })
    }

    /// Decide upgrade ownership once, after response middleware has run.
    ///
    /// A successful CONNECT or a validated HTTP/1.1 protocol switch can
    /// forward the final response's own origin upgrade. A selected middleware
    /// relay takes precedence over fallback.
    ///
    /// `Some` returns the fallback future. It resolves to both upgraded streams
    /// with any explicitly selected middleware metadata, or to an error if
    /// the transport handoff fails. `None` means the response refused the upgrade,
    /// a stream was unavailable, or another handler claimed the upgrade.
    #[must_use]
    pub fn finish(
        self,
        response: &mut Response,
    ) -> Option<
        impl Future<Output = Result<BridgeIo<Upgraded, Upgraded>, BoxError>> + Send + 'static + use<>,
    > {
        if !response.extensions().self_contains::<OnUpgrade>() {
            return None;
        }
        let accepted = if self.connect {
            response.status().is_success()
        } else if let Some(context) = self.http1.as_ref()
            && response.status() == StatusCode::SWITCHING_PROTOCOLS
        {
            // Middleware can change the origin's accepted handshake.
            sanitize_hop_by_hop_response(response, context);
            response.status() == StatusCode::SWITCHING_PROTOCOLS
        } else {
            false
        };
        if !accepted {
            return None;
        }
        let egress = response
            .extensions()
            .self_get_ref::<HttpUpgradeMitmRelayExtensions>()
            .cloned();
        let ingress = self.ingress_extensions.clone();
        let pair = self.selection.finish(response.extensions())?;
        Some(async move {
            let (ingress_stream, egress_stream) = pair.await?;
            ingress_stream.extensions().extend(&ingress.0);
            if let Some(egress) = egress {
                egress_stream.extensions().extend(&egress.0);
            }
            Ok(Bridge::io(ingress_stream, egress_stream))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, UPGRADE};
    use crate::headers::{HeaderMapExt as _, Upgrade as UpgradeHeader};
    use crate::io::upgrade;
    use crate::layer::version_adapter::{ResponseVersionAdaptCtx, adapt_response_version};
    use crate::proto::ext::Protocol;
    use crate::{Body, Method};
    use rama_core::{ServiceInput, bytes::Bytes};

    const SAMPLE_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

    fn upgraded() -> Upgraded {
        Upgraded::new(ServiceInput::new(tokio::io::duplex(64).0), Bytes::new())
    }

    #[tokio::test]
    async fn a_translated_extended_connect_accept_keeps_its_h1_upgrade_and_pairs() {
        for protocol in [Protocol::WEBSOCKET, Protocol::CONNECT_UDP] {
            for version in [Version::HTTP_2, Version::HTTP_3] {
                let case = format!("{protocol} {version:?}");
                let mut builder = Request::builder()
                    .method(Method::GET)
                    .version(Version::HTTP_11)
                    .uri("https://example.com/tunnel")
                    .header(UPGRADE, protocol.as_str())
                    .header(CONNECTION, "upgrade");
                if protocol.is_websocket() {
                    builder = builder.header(SEC_WEBSOCKET_KEY, SAMPLE_KEY);
                }
                let request = builder.body(Body::empty()).unwrap();
                let (ingress, ingress_upgrade) = upgrade::pending();
                request.extensions().insert(ingress_upgrade);
                let request_ctx = ResponseVersionAdaptCtx::from_request(&request);
                let dispatch = UpgradeDispatch::begin(&request).unwrap();

                let mut response = Response::builder()
                    .version(version)
                    .status(StatusCode::OK)
                    .body(Body::empty())
                    .unwrap();
                let (egress, egress_upgrade) = upgrade::pending();
                response.extensions().insert(egress_upgrade);
                adapt_response_version(&mut response, &request_ctx).unwrap();

                let fallback = dispatch
                    .finish(&mut response)
                    .unwrap_or_else(|| panic!("{case}: the translated accept must pair"));
                assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS, "{case}");
                assert!(
                    response
                        .headers()
                        .typed_get::<UpgradeHeader>()
                        .is_some_and(|upgrade| upgrade.is_protocol(&protocol)),
                    "{case}"
                );
                assert_eq!(
                    response.headers().contains_key(SEC_WEBSOCKET_ACCEPT),
                    protocol.is_websocket(),
                    "{case}"
                );

                ingress.fulfill(upgraded());
                egress.fulfill(upgraded());
                assert!(fallback.await.is_ok(), "{case}");
            }
        }
    }
}
