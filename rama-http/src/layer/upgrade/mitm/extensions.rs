use rama_core::{
    Service,
    error::BoxError,
    extensions::{Extension, Extensions, ExtensionsRef},
    io::BridgeIo,
    service::BoxService,
};

use crate::{Response, io::upgrade::Upgraded};

/// Hands a middleware-selected upgrade relay back to the transport.
///
/// Each upgraded stream has one consumer. Native HTTP/3 CONNECT completes
/// upgrades inside the request future. The transport inserts the extension
/// with [`Self::transport_owned`] before calling
/// [`HttpUpgradeMitmRelay`](super::HttpUpgradeMitmRelay).
/// The middleware then leaves both upgrade handles with the transport. If
/// a matcher selects a relay, the middleware attaches it to the response.
/// Without the request marker, the middleware drives the upgrade itself.
///
/// The transport reads [`Self::relay_from_response`] before sending the
/// successful upgrade response. Once both upgrades complete, it transfers
/// [`HttpUpgradeMitmRelayExtensions`] to the corresponding streams and runs
/// the selected relay. If there is no selection, it uses normal forwarding.
/// Both lookups are message-local, so a replacement response cannot inherit
/// a selection. The transport handles upgrade and relay errors.
///
/// Awaiting the relay inside the request future lets graceful shutdown drain
/// the tunnel. Cancelling the request drops the relay and both streams.
#[derive(Debug, Clone, Extension)]
#[extension(tags(http))]
pub struct HttpUpgradeMitmRelayHandoff {
    relay: Option<BoxService<BridgeIo<Upgraded, Upgraded>, (), BoxError>>,
}

impl HttpUpgradeMitmRelayHandoff {
    /// Mark a request whose transport will complete both upgrades.
    #[must_use]
    pub const fn transport_owned() -> Self {
        Self { relay: None }
    }

    /// Return the relay selected for this response, if any.
    ///
    /// Check that the response accepts the upgrade before calling this method.
    /// A selection is local to the response. The returned service can outlive
    /// the response so the transport can send it before running the relay.
    #[must_use]
    pub fn relay_from_response<B>(
        response: &Response<B>,
    ) -> Option<BoxService<BridgeIo<Upgraded, Upgraded>, (), BoxError>> {
        response.extensions().self_get_ref::<Self>()?.relay.clone()
    }

    pub(super) fn is_transport_owned(&self) -> bool {
        self.relay.is_none()
    }

    pub(super) fn selected(
        relay: impl Service<BridgeIo<Upgraded, Upgraded>, Output = (), Error = BoxError>,
    ) -> Self {
        Self {
            relay: Some(relay.boxed()),
        }
    }
}

/// Message-local metadata selected for an HTTP MITM upgrade.
///
/// Request matchers can insert this on the matched request to transfer values
/// to the upgraded ingress stream. Response matchers and middleware can insert
/// it on the response to transfer values to the upgraded egress stream.
/// [`HttpUpgradeMitmRelay`](super::HttpUpgradeMitmRelay) transfers these values
/// only after both upgrades succeed, before calling the relay service. A
/// transport using [`HttpUpgradeMitmRelayHandoff`] transfers these values
/// itself.
/// The relay reserves a shared request-local selection before calling inner
/// HTTP middleware and a response-local selection before returning the response.
/// Middleware can append values to these selections before the server
/// completes the ingress upgrade. Use `self_get_ref_or_insert(Self::default)`
/// to extend an existing selection instead of replacing its marker.
///
/// Only a message's own marker is used: a response must not inherit the
/// request's selection through its extension parent chain. The payload should
/// contain independently owned metadata, never the message's extensions or
/// its structural `Ingress`, `Egress`, or `OnUpgrade` state. In particular,
/// snapshots of HTTP parts should have empty extensions to avoid ownership
/// cycles and retaining resources from the HTTP exchange.
///
/// # Selecting response metadata
///
/// To make response metadata available to the upgraded egress transport,
/// insert it into this selection. Store it on the HTTP response as well
/// when HTTP middleware needs access to the same value:
///
/// ```
/// use rama_core::extensions::{Extension, ExtensionsRef};
/// use rama_http::{Response, layer::upgrade::mitm::HttpUpgradeMitmRelayExtensions};
///
/// #[derive(Debug, Clone, Extension)]
/// struct NegotiatedProtocol(&'static str);
///
/// let response = Response::new(());
/// let protocol = NegotiatedProtocol("chat");
/// // Keep the value on the HTTP response if HTTP middleware also needs it.
/// response.extensions().insert(protocol.clone());
/// // Append to the shared selection, including when an inner relay reserved it.
/// let selected = &response
///     .extensions()
///     .self_get_ref_or_insert(HttpUpgradeMitmRelayExtensions::default)
///     .0;
/// selected.insert(protocol);
/// # assert_eq!(selected.get_ref::<NegotiatedProtocol>().unwrap().0, "chat");
/// ```
///
/// Use the same pattern on a matched request for ingress metadata. Always use
/// the local lookup shown here so a response cannot reuse its request's
/// selection through the extension parent chain.
#[derive(Debug, Clone, Default, Extension)]
pub struct HttpUpgradeMitmRelayExtensions(pub Extensions);
