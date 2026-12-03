//! HTTP/3 inspection inside a client's established CONNECT-UDP tunnel.

use rama::{
    Layer as _, Service,
    error::BoxError,
    graceful::WeakScope,
    http::{
        HeaderName, HeaderValue,
        io::upgrade::Upgraded,
        layer::{set_header::SetResponseHeaderLayer, upgrade::mitm::HttpUpgradeMitmRelayLayer},
        proxy::{h3::Http3MitmRelay, mitm::DefaultErrorResponse},
    },
    io::BridgeIo,
    layer::{ArcLayer, ConsumeErrLayer, MapInput},
    matcher::{MatcherRouter, match_fn},
    net::tls::ApplicationProtocol,
    proxy::masque::connect_udp::ConnectUdpRequestMatcher,
    proxy::masque::connect_udp::mitm::{
        ConnectUdpMitmRelay, ConnectUdpRelayRequestMatcher, ConnectUdpTunnel, TunnelDatagramSocket,
    },
    quic::{
        proto::VarInt,
        proxy::{
            InputWithQuicClientHello, PeekQuicClientHelloService, QuicMitmRelay,
            QuicPeekFallbackPolicy,
        },
        tls::BoringTlsProvider,
    },
    service::service_fn,
    udp::PrefixedDatagramSocket,
};

use crate::{policy::DomainExclusionList, state::LiveSettings};

type PeekedTunnel = ConnectUdpTunnel<PrefixedDatagramSocket<TunnelDatagramSocket>>;
type TunnelHello = InputWithQuicClientHello<PeekedTunnel>;

/// Inspect one layer of HTTP/3. Further CONNECT-UDP tunnels use opaque forwarding.
pub(crate) fn matcher(
    scope: WeakScope,
    settings: &LiveSettings,
) -> ConnectUdpRelayRequestMatcher<
    impl Service<BridgeIo<Upgraded, Upgraded>, Output = (), Error = BoxError> + Clone + use<>,
> {
    let http = Http3MitmRelay::new(scope.clone()).with_http_middleware((
        ConsumeErrLayer::trace_as_debug().with_response(DefaultErrorResponse),
        SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-rama-inner-relay"),
            HeaderValue::from_static("h3"),
        ),
        HttpUpgradeMitmRelayLayer::new(
            scope.clone(),
            ConnectUdpRelayRequestMatcher::default_with_scope(scope.clone()),
        ),
        ArcLayer::new(),
    ));

    let tls = &settings.tls_mitm_relay;
    let terminate = QuicMitmRelay::new(
        tls.issuer().clone(),
        scope.clone(),
        settings.server_auth.quic(tls.keylog_intent_ref().clone()),
        VarInt::from_u32(super::FAILURE),
    )
    .into_layer(http);

    let exclusions = DomainExclusionList::new(settings.exclude_domains.iter());
    let inspect_http3 = match_fn(move |session: &TunnelHello| {
        let hello = &session.peeked.client_hello;
        let Some(name) = hello.ext_server_domain() else {
            return false;
        };
        !exclusions.is_excluded(name)
            && hello
                .ext_alpn()
                .is_some_and(|alpn| alpn.contains(&ApplicationProtocol::HTTP_3))
    });

    let inspect = MapInput::new(terminate, |session: TunnelHello| {
        session.map_input(ConnectUdpTunnel::into_datagrams)
    });
    let passthrough = MapInput::new(service_fn(forward), |session: TunnelHello| session.input);
    let route = MatcherRouter(((inspect_http3, inspect), passthrough));

    let peek = PeekQuicClientHelloService::new(BoringTlsProvider::new(), route)
        .with_fallback_policy(QuicPeekFallbackPolicy::ALL)
        .with_fallback(service_fn(forward));

    // A private URI template can hide the UDP target. Forward that tunnel
    // immediately so even a server-first protocol can make progress.
    let known_target = match_fn(|tunnel: &ConnectUdpTunnel| tunnel.target().is_some());
    let route = MatcherRouter(((known_target, peek), service_fn(forward)));

    // The outer HTTP upgrade task holds only the handle to this nested stack.
    let relay = ConnectUdpMitmRelay::routed(route).with_scope(scope).boxed();
    ConnectUdpRelayRequestMatcher::new(relay)
        .with_target_extraction(ConnectUdpRequestMatcher::default())
}

async fn forward<I>(tunnel: ConnectUdpTunnel<I>) -> Result<(), BoxError> {
    tunnel.forward();
    Ok(())
}
