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
