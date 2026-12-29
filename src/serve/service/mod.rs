//! Service builders for embedded applications and standalone servers.

#[cfg(all(feature = "boring", feature = "acme"))]
pub mod acme;

core::cfg_select! {
    feature = "boring" => {
        use crate::tls::boring::{client::TlsConnectorLayer, server::TlsAcceptorLayer};
    }
    feature = "rustls" => {
        use crate::tls::rustls::{client::TlsConnectorLayer, server::TlsAcceptorLayer};
    }
    _ => {}
}

#[cfg(feature = "icap")]
pub mod icap;

#[cfg(any(feature = "boring", feature = "rustls"))]
pub mod stunnel;

pub mod echo;
pub mod fs;
pub mod geo;
pub mod http_security;
pub mod ip;
pub mod metrics;
pub mod reverse_proxy;

#[cfg(feature = "quic")]
pub mod quic_ingress;

#[cfg(feature = "tls")]
pub mod sni;

pub mod wire_names;

mod transport;

#[cfg(any(feature = "boring", feature = "rustls"))]
pub use transport::{TlsAcceptorLayers, tls_acceptor_layers};

#[cfg(feature = "roto")]
pub mod roto;

#[cfg(feature = "quic")]
use {
    crate::{Service, quic},
    std::convert::Infallible,
};

use crate::{
    combinators::Either7,
    http::{
        headers::forwarded::{
            CFConnectingIp, ClientIp, TrueClientIp, XClientIp, XForwardedFor, XRealIp,
        },
        layer::forwarded::GetForwardedHeaderLayer,
    },
    serve::ForwardKind,
};

/// What the echo and ip builders produce next to their TCP service: an HTTP/3 service for
/// accepted QUIC connections, or nothing without the `quic` feature.
#[cfg(feature = "quic")]
trait MaybeHttp3Service: Service<quic::Connection, Output = (), Error = Infallible> {}
#[cfg(feature = "quic")]
impl<S: Service<quic::Connection, Output = (), Error = Infallible>> MaybeHttp3Service for S {}
#[cfg(not(feature = "quic"))]
trait MaybeHttp3Service {}
#[cfg(not(feature = "quic"))]
impl<T> MaybeHttp3Service for T {}

/// The forwarded-header extraction layer selected by a [`ForwardKind`].
///
/// `None` means no extraction: the default, and `HaProxy` (which forwards at
/// the transport layer instead).
type HttpForwardedLayer = Option<
    Either7<
        GetForwardedHeaderLayer,
        GetForwardedHeaderLayer<XForwardedFor>,
        GetForwardedHeaderLayer<XClientIp>,
        GetForwardedHeaderLayer<ClientIp>,
        GetForwardedHeaderLayer<XRealIp>,
        GetForwardedHeaderLayer<CFConnectingIp>,
        GetForwardedHeaderLayer<TrueClientIp>,
    >,
>;

/// Build the HTTP forwarded-header extraction layer selected by `forward`,
/// shared by the echo and fs services.
pub(super) fn http_forwarded_layer(forward: Option<&ForwardKind>) -> HttpForwardedLayer {
    match forward {
        None | Some(ForwardKind::HaProxy) => None,
        Some(ForwardKind::Forwarded) => Some(Either7::A(GetForwardedHeaderLayer::forwarded())),
        Some(ForwardKind::XForwardedFor) => {
            Some(Either7::B(GetForwardedHeaderLayer::x_forwarded_for()))
        }
        Some(ForwardKind::XClientIp) => {
            Some(Either7::C(GetForwardedHeaderLayer::<XClientIp>::new()))
        }
        Some(ForwardKind::ClientIp) => Some(Either7::D(GetForwardedHeaderLayer::<ClientIp>::new())),
        Some(ForwardKind::XRealIp) => Some(Either7::E(GetForwardedHeaderLayer::<XRealIp>::new())),
        Some(ForwardKind::CFConnectingIp) => {
            Some(Either7::F(GetForwardedHeaderLayer::<CFConnectingIp>::new()))
        }
        Some(ForwardKind::TrueClientIp) => {
            Some(Either7::G(GetForwardedHeaderLayer::<TrueClientIp>::new()))
        }
    }
}
