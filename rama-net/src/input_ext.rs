//! Small, single-concern accessor traits for reading routing/transport
//! properties off a service input (an http request, a connect target, …).
//!
//! Each concern (URI, path, authority, protocol, http version, transport) is
//! its own small trait, so a caller reads exactly the piece it needs instead of
//! building a combined context up front.
//!
//! Design (matching [`ClientIp`](crate::ClientIp)): each *resolution* trait has
//! no [`ExtensionsRef`] bound and is never
//! blanket-derived from another trait — every input type opts in with the
//! resolution that fits it (the http `Request`/`Parts` impls in `rama-http-types`
//! walk the `Forwarded` → uri → `Host` → TLS SNI chain, their target view skips `Forwarded`;
//! a transport target resolves its authority directly). The only blanket impls
//! are the trivial reference-forwarding ones and the composed connector
//! accessors, whose methods are purely derived.
//!
//! The return type *is* the fallibility contract: an `Option` may be absent (a
//! caller that requires it does `.ok_or_else(|| …)?` with its own error);
//! [`transport_protocol`](TransportProtocolInputExt::transport_protocol) is
//! always known, so it returns a bare value.
//!
//! Each resolution trait also carries **default methods** built on its one
//! required accessor (e.g. [`AuthorityInputExt::host_as_domain`]), so callers
//! get ergonomic projections without re-writing the same closure chains.
//!
//! # Which one to use
//!
//! An HTTP request has two views of its target resource (RFC 9110 §7.1). The plain
//! accessors, [`authority`](AuthorityInputExt::authority) and
//! [`protocol`](ProtocolInputExt::protocol), say what the end client asked for and may come
//! from `Forwarded` context: use them for routing, policy and logs. The `target_*` ones,
//! [`target_authority`](AuthorityInputExt::target_authority) and
//! [`target_protocol`](ProtocolInputExt::target_protocol), say what this hop dials, names in
//! TLS SNI and keys its connection pool by, and never read forwarded context. `http_version`
//! and `target_http_version` split the same way.

use crate::Protocol;

use crate::address::{Domain, Host, HostWithOptPort, HostWithPort};

#[cfg(feature = "std")]
use crate::client::{ConnectorTarget, ConnectorTransportProtocol};

#[cfg(feature = "std")]
use crate::http::Version;
use crate::transport::TransportProtocol;
use crate::uri::{PathRef, Uri};

#[cfg(feature = "std")]
use rama_core::extensions::ExtensionsRef;

/// Read the [`Uri`] of a service input that carries one.
///
/// Unlike the other `*InputExt` traits (which return an `Option` because they
/// *resolve* a property that may be absent), this is a structural **capability**:
/// a type implements it only when it always has a URI, so `uri()` returns a
/// `&Uri` directly. Plenty of inputs besides http requests carry a URI (a bare
/// [`Uri`], a redirect target, a url-keyed config, …), which is why this lives
/// next to the http request impls rather than being tied to them.
///
/// Note: a `UriInputExt` is **not** automatically an [`AuthorityInputExt`] /
/// [`ProtocolInputExt`] — an http request, for instance, resolves its authority
/// from more than just its URI (proxy target, TLS SNI, `Forwarded`, `Host`), so
/// those impls are deliberately per-type rather than blanket-derived from here.
pub trait UriInputExt {
    /// The [`Uri`] this input carries.
    fn uri(&self) -> &Uri;
}

impl<T: UriInputExt + ?Sized> UriInputExt for &T {
    fn uri(&self) -> &Uri {
        (**self).uri()
    }
}

impl UriInputExt for Uri {
    fn uri(&self) -> &Uri {
        self
    }
}

/// Read the URI path of a service input.
///
/// Implementations should return a typed [`PathRef`] and use
/// [`Uri::path_ref_or_root`] when the path comes from a [`Uri`], so an empty URI
/// path is observed as `/` and callers never need to fall back to raw strings.
pub trait PathInputExt {
    /// The path to route against.
    fn path_ref(&self) -> PathRef<'_>;
}

impl<T: PathInputExt + ?Sized> PathInputExt for &T {
    fn path_ref(&self) -> PathRef<'_> {
        (**self).path_ref()
    }
}

impl PathInputExt for Uri {
    fn path_ref(&self) -> PathRef<'_> {
        self.path_ref_or_root()
    }
}

/// Read the routing **authority** (`host[:port]`) of a service input.
///
/// This is the HTTP routing authority — the `:authority` pseudo-header / `Host`
/// header target — so it is a [`HostWithOptPort`], **not** the RFC-3986
/// [`Authority`](crate::address::Authority) type (userinfo is never used for
/// routing). Returns `None` when no authority can be resolved.
pub trait AuthorityInputExt {
    /// The routing authority (`host[:port]`), or `None` if none is resolvable.
    ///
    /// For an HTTP request this is what the end client asked for, and may come from
    /// forwarded context. Where to connect is [`Self::target_authority`].
    fn authority(&self) -> Option<HostWithOptPort>;

    /// The input's own target (`host[:port]`), never resolved from forwarded context: what
    /// a connector dials, names in TLS SNI and keys its pool by.
    fn target_authority(&self) -> Option<HostWithOptPort> {
        self.authority()
    }

    /// The authority [`Host`], dropping any port.
    fn host(&self) -> Option<Host> {
        self.authority().map(|a| a.host)
    }

    /// The authority host as a [`Domain`], or `None` if absent or not a domain
    /// (e.g. an IP literal).
    fn host_as_domain(&self) -> Option<Domain> {
        self.authority().and_then(|a| a.host.try_into_domain().ok())
    }

    /// The authority port, if one is set explicitly.
    fn port(&self) -> Option<u16> {
        self.authority().and_then(|a| a.port_u16())
    }

    /// Resolve the logical authority with its explicit port, the application
    /// protocol's default port, or finally `fallback`.
    ///
    /// This does not apply a connector target override. `None` means the host or port could
    /// not be resolved. Use [`Self::authority`] when retaining a portless
    /// authority is useful.
    fn authority_with_default_port(&self, fallback: Option<u16>) -> Option<HostWithPort>
    where
        Self: ProtocolInputExt,
    {
        self.authority().and_then(|authority| {
            authority.into_host_with_port(self.protocol_default_port().or(fallback))
        })
    }

    /// [`Self::authority_with_default_port`] for the [target](Self::target_authority): the
    /// [target protocol](ProtocolInputExt::target_protocol)'s default port, then `fallback`.
    fn target_authority_with_default_port(&self, fallback: Option<u16>) -> Option<HostWithPort>
    where
        Self: ProtocolInputExt,
    {
        self.target_authority().and_then(|authority| {
            authority.into_host_with_port(
                self.target_protocol()
                    .and_then(Protocol::default_port)
                    .or(fallback),
            )
        })
    }
}

impl<T: AuthorityInputExt + ?Sized> AuthorityInputExt for &T {
    fn authority(&self) -> Option<HostWithOptPort> {
        (**self).authority()
    }

    fn target_authority(&self) -> Option<HostWithOptPort> {
        (**self).target_authority()
    }
}

/// Read the application-layer [`Protocol`] (scheme) of a service input.
pub trait ProtocolInputExt {
    /// The application protocol, or `None` if it can't be determined.
    ///
    /// For an HTTP request this is what the end client used, and may come from forwarded
    /// context. The protocol to connect with is [`Self::target_protocol`].
    fn protocol(&self) -> Option<&Protocol>;

    /// The input's own application protocol, never resolved from forwarded context.
    fn target_protocol(&self) -> Option<&Protocol> {
        self.protocol()
    }

    /// The default port of the resolved [`Protocol`] (e.g. 443 for HTTPS), or
    /// `None` if the protocol is unknown or portless.
    fn protocol_default_port(&self) -> Option<u16> {
        self.protocol().and_then(|p| p.default_port())
    }
}

impl<T: ProtocolInputExt + ?Sized> ProtocolInputExt for &T {
    fn protocol(&self) -> Option<&Protocol> {
        (**self).protocol()
    }

    fn target_protocol(&self) -> Option<&Protocol> {
        (**self).target_protocol()
    }
}

/// Read the contextual HTTP [`Version`] of a service input.
///
/// For an HTTP request this may resolve the original client version from
/// forwarded context, so it is not necessarily the egress version a connector
/// should establish. Connector code should use [`TargetHttpVersionInputExt`].
/// It is `None` for non-HTTP inputs (e.g. a raw transport target).
#[cfg(feature = "std")]
pub trait HttpVersionInputExt {
    /// The HTTP version, or `None` for non-HTTP inputs.
    fn http_version(&self) -> Option<Version>;
}

#[cfg(feature = "std")]
impl<T: HttpVersionInputExt + ?Sized> HttpVersionInputExt for &T {
    fn http_version(&self) -> Option<Version> {
        (**self).http_version()
    }
}

/// Read the target HTTP [`Version`] a connector should establish.
///
/// This is deliberately separate from [`HttpVersionInputExt`], which may
/// resolve the original client version from forwarded request context. A
/// connector needs the selected egress version instead.
#[cfg(feature = "std")]
pub trait TargetHttpVersionInputExt {
    /// The selected egress HTTP version, or `None` if none is available.
    fn target_http_version(&self) -> Option<Version>;

    /// Resolve the selected egress HTTP version with a post-negotiation fallback.
    ///
    /// Implementations that can distinguish an explicit target from an
    /// implicit input version should override this method so `fallback` is
    /// considered between those two sources.
    fn target_http_version_with_fallback(&self, fallback: Option<Version>) -> Option<Version> {
        self.target_http_version().or(fallback)
    }
}

#[cfg(feature = "std")]
impl<T: TargetHttpVersionInputExt + ?Sized> TargetHttpVersionInputExt for &T {
    fn target_http_version(&self) -> Option<Version> {
        (**self).target_http_version()
    }

    fn target_http_version_with_fallback(&self, fallback: Option<Version>) -> Option<Version> {
        (**self).target_http_version_with_fallback(fallback)
    }
}

/// Read the transport-layer [`TransportProtocol`] (TCP/UDP) of a service input.
///
/// Always known, so this is infallible.
pub trait TransportProtocolInputExt {
    /// The transport protocol (TCP or UDP).
    fn transport_protocol(&self) -> Option<TransportProtocol>;
}

impl<T: TransportProtocolInputExt + ?Sized> TransportProtocolInputExt for &T {
    fn transport_protocol(&self) -> Option<TransportProtocol> {
        (**self).transport_protocol()
    }
}

#[cfg(feature = "std")]
mod private {
    use super::{AuthorityInputExt, ProtocolInputExt, TransportProtocolInputExt};

    /// Seals [`ConnectorTargetInputExt`](super::ConnectorTargetInputExt): it is
    /// purely derived from [`AuthorityInputExt`] + [`ProtocolInputExt`], so it must
    /// never be implemented by hand.
    pub trait Sealed {}
    impl<T: AuthorityInputExt + ProtocolInputExt + ?Sized> Sealed for T {}

    /// Seals [`ConnectorTransportProtocolInputExt`](super::ConnectorTransportProtocolInputExt):
    /// it is purely derived from [`TransportProtocolInputExt`] and extensions.
    pub trait TransportSealed {}
    impl<T: TransportProtocolInputExt + ?Sized> TransportSealed for T {}
}

/// Resolve the physical transport protocol a connector should establish.
///
/// The ordinary [`TransportProtocolInputExt`] remains the input's logical
/// transport. Connector-routing layers can overwrite only the physical route
/// by inserting [`ConnectorTransportProtocol`].
#[cfg(feature = "std")]
pub trait ConnectorTransportProtocolInputExt:
    TransportProtocolInputExt + ExtensionsRef + private::TransportSealed
{
    /// The physical connector transport override, then the logical transport.
    fn connector_transport_protocol(&self) -> Option<TransportProtocol> {
        self.extensions()
            .get_ref::<ConnectorTransportProtocol>()
            .map(|protocol| protocol.0)
            .or_else(|| self.transport_protocol())
    }
}

#[cfg(feature = "std")]
impl<T: TransportProtocolInputExt + ExtensionsRef + ?Sized> ConnectorTransportProtocolInputExt
    for T
{
}

/// Resolve the **transport address** (`host:port`) to connect to: the routing
/// [`authority`](AuthorityInputExt::authority) with the application
/// [`protocol`](ProtocolInputExt::protocol)'s default port as the port fallback.
///
/// Auto-implemented (and sealed) for every input that is both an
/// [`AuthorityInputExt`] and a [`ProtocolInputExt`]; it yields the typed
/// `host:port` a connector needs, and is never implemented by hand.
#[cfg(feature = "std")]
pub trait ConnectorTargetInputExt:
    AuthorityInputExt + ProtocolInputExt + ExtensionsRef + private::Sealed
{
    /// The `host:port` to connect to: the authority's port if set, else the
    /// protocol's default port. `None` when no host (or no port) resolves.
    ///
    /// NOTE that this method respects the extension [`ConnectorTarget`]
    /// as overwrite, used for proxy connections and similar bypasses.
    fn connector_target(&self) -> Option<ConnectorTarget> {
        if let Some(target) = self.extensions().get_ref::<ConnectorTarget>() {
            return Some(target.clone());
        }

        self.target_authority_with_default_port(None)
            .map(ConnectorTarget::Authority)
    }

    /// The `host:port` of [`connector_target`](Self::connector_target), for callers that name
    /// the target and do not dial it: a socket address gives its IP and port.
    fn connector_authority(&self) -> Option<HostWithPort>;

    /// Like [`connector_authority`](Self::connector_authority) but with `default_port` as
    /// the ultimate fallback, as [`connector_target_with_default_port`](Self::connector_target_with_default_port).
    fn connector_authority_with_default_port(&self, default_port: u16) -> Option<HostWithPort>;

    /// Like [`connector_target`](Self::connector_target) but with `default_port` as
    /// the ultimate fallback (ConnectorTarget → authority port → protocol default → `default_port`),
    /// so it yields `Some` whenever an authority resolves at all.
    ///
    /// NOTE that this method respects the extension [`ConnectorTarget`]
    /// as overwrite, used for proxy connections and similar bypasses.
    fn connector_target_with_default_port(&self, default_port: u16) -> Option<ConnectorTarget> {
        if let Some(target) = self.extensions().get_ref::<ConnectorTarget>() {
            return Some(target.clone());
        }

        self.target_authority_with_default_port(Some(default_port))
            .map(ConnectorTarget::Authority)
    }
}

#[cfg(feature = "std")]
impl<T: AuthorityInputExt + ProtocolInputExt + ExtensionsRef + ?Sized> ConnectorTargetInputExt
    for T
{
    fn connector_authority(&self) -> Option<HostWithPort> {
        self.connector_target().map(ConnectorTarget::into_authority)
    }

    fn connector_authority_with_default_port(&self, default_port: u16) -> Option<HostWithPort> {
        self.connector_target_with_default_port(default_port)
            .map(ConnectorTarget::into_authority)
    }
}

#[cfg(test)]
mod tests {
    use super::{PathInputExt, UriInputExt};
    use crate::uri::{PathPattern, Uri};

    #[test]
    fn uri_input_ref_forwards_to_inner_uri() {
        let uri: Uri = "https://example.com/a%2Fb?q=1".parse().unwrap();
        let uri_ref = &uri;
        let forwarded = <&Uri as UriInputExt>::uri(&uri_ref);

        assert_eq!(forwarded.path_ref_or_root(), "/a%2Fb");
        assert_ne!(forwarded.path_ref_or_root(), "/a/b");
    }

    #[test]
    fn path_input_ref_forwards_to_inner_path() {
        let uri: Uri = "https://example.com/a%2Fb?q=1".parse().unwrap();
        let uri_ref = &uri;
        let forwarded = <&Uri as PathInputExt>::path_ref(&uri_ref);

        assert_eq!(uri.path_ref(), "/a%2Fb");
        assert_eq!(forwarded, "/a%2Fb");
        assert_ne!(forwarded, "/a/b");
    }

    #[test]
    fn path_input_for_uri_uses_root_fallback() {
        let uri: Uri = "https://example.com".parse().unwrap();

        assert_eq!(uri.path_ref(), "/");
    }

    #[test]
    fn uri_pattern_helpers_route_through_typed_path() {
        let uri: Uri = "https://example.com/api/acme/widgets".parse().unwrap();
        let pattern = PathPattern::new("/api/{tenant}/widgets");
        let miss = PathPattern::new("/api/{tenant}/orders");

        assert!(uri.is_pattern_match(&pattern));
        assert!(!uri.is_pattern_match(&miss));

        let captures = uri.pattern_captures(&pattern).unwrap();
        assert_eq!(captures.get("tenant"), Some("acme"));
        assert!(uri.pattern_captures(&miss).is_none());
    }
}
