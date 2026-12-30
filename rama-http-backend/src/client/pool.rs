//! HTTP connection pool: connection identity and connector assembly.

use std::{num::NonZeroUsize, sync::LazyLock, time::Duration};

use ahash::RandomState;
use rama_core::error::BoxError;
use rama_core::{
    Layer,
    extensions::{Extensions, ExtensionsRef},
};
use rama_http_types::{
    Version,
    conn::{FallbackHttpVersion, H2ClientContextParams, TargetHttpVersion},
    proto::{
        HeaderValueWhitespacePolicy,
        ext::extended_connect_pseudo_scheme,
        h2::PseudoHeaderOrder,
        h3::{
            ClientSettingsProfile, control::ClientControlPreferences,
            critical_streams::Preferences as CriticalStreamPreferences, qpack::EncoderPreferences,
        },
    },
};
use rama_net::client::pool::{
    BasicConnId, BasicConnIdentifier, ConnID, MultiplexPool, MuxSelection, PooledConnector,
    ReqToConnID, SaturationPolicy,
};
use rama_net::client::{ConnectRequest, ConnectorService};
use rama_net::http::HttpRequestVersion;
use rama_net::tls::{ApplicationProtocol, TlsAlpn};
use rama_net::{
    HttpVersionInputExt, ProtocolInputExt, TargetHttpVersionInputExt, address::ProxyAddress,
};
use rama_tls::client::TlsPoolId;

use super::{
    BindBodyToConnLayer, BindBodyToConnector, H2MaxQueuedInformationalBytes, Http1BodyDrainConfig,
    MaxInformationalResponses, RefusedStreamBudget, h2_preferences::H2WirePreferences,
    proxy::forwarding_proxy,
};
#[cfg(feature = "quic")]
use {
    super::h3::{Http3Coalescing, coalescing::pool_group},
    rama_quic_proto::profile::QuicProfile,
    std::sync::Arc,
};

/// Default HTTP pooled connector assembled by
/// [`HttpPooledConnectorConfig::build_connector`].
pub type HttpPooledConnector<S, R = HttpConnIdentifier> = BindBodyToConnector<
    PooledConnector<
        S,
        MultiplexPool<<S as ConnectorService<ConnectRequest>>::Connection, HttpConnId>,
        R,
    >,
>;

/// HTTP connection-pool identifier derived from the network route, any version
/// requirement that constrains the physical connection, and whether plaintext
/// HTTP uses forward-proxy or CONNECT-tunnel semantics.
///
/// A pool belongs to a fixed connector policy. TLS connectors publish their
/// compatibility rules on established connections; pool checkout matches the
/// key these rules derive from request extensions. An explicit [`TlsPoolId`]
/// may additionally partition custom connection identities. Injecting the same
/// pool into multiple connectors requires compatible fixed policies or a
/// custom connection-ID namespace. Retire the pool before changing those
/// defaults or the behavior of mutable native hooks.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct HttpConnIdentifier;

impl HttpConnIdentifier {
    /// Create an HTTP connection-pool identifier.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

/// Connection identity produced by [`HttpConnIdentifier`].
///
/// Besides physical route and HTTP-version requirements, this identity keeps
/// explicit HTTP/2 wire preferences, QUIC profiles and HTTP/3 SETTINGS, startup,
/// encoding and control preferences, a [`HeaderValueWhitespacePolicy`] and the
/// [`MaxInformationalResponses`] and [`RefusedStreamBudget`] limits distinct by value,
/// through one compact digest.
/// It also keeps
/// plaintext forward-proxy connections separate from plaintext CONNECT
/// tunnels. Those connections address the same proxy socket but use different
/// HTTP request semantics. Origins of one `Http3Coalescing` set share an
/// identity per endpoint instead of per authority.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HttpConnId {
    reusable: bool,
    tls: Option<TlsPoolId>,
    wire: Option<WireDigest>,
    #[cfg(feature = "quic")]
    coalescing: Option<Arc<Http3Coalescing>>,
    network: BasicConnId,
    required_version: Option<Version>,
}

/// Request preferences that change a connection's wire image or the limits it holds its
/// origin to, reduced to one process-local digest: a connection is reused only for equal
/// preferences.
///
/// Two lanes with distinct, randomly keyed `RandomState`s keep this compact while
/// making a collision less likely than with one 64-bit hash. It is computed per
/// request, hence a fast keyed hash; this is deliberately not a cryptographic digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct WireDigest([u64; 2]);

static WIRE_HASHERS: LazyLock<[RandomState; 2]> =
    LazyLock::new(|| [RandomState::new(), RandomState::new()]);

fn wire_digest(extensions: &Extensions, http1: bool) -> Option<WireDigest> {
    if !has_wire_preferences(extensions) {
        return None;
    }
    let max_informational = extensions.get_ref::<MaxInformationalResponses>();
    // HTTP/1 has no wire image for the others to change, and keeping them would split its
    // pool by the inbound peer's H2 order; it ends its connection on what the budget counts.
    let multiplexed = (!http1).then(|| {
        #[cfg(feature = "quic")]
        let quic_profile = extensions.get_ref::<QuicProfile>();
        #[cfg(not(feature = "quic"))]
        let quic_profile: Option<&()> = None;
        (
            quic_profile,
            H2WirePreferences::from_extensions(extensions),
            extensions.get_ref::<ClientSettingsProfile>(),
            extensions.get_ref::<CriticalStreamPreferences>(),
            extensions.get_ref::<EncoderPreferences>(),
            extensions.get_ref::<ClientControlPreferences>(),
            extensions.get_ref::<HeaderValueWhitespacePolicy>(),
            extensions.get_ref::<RefusedStreamBudget>(),
            extensions.get_ref::<H2MaxQueuedInformationalBytes>(),
        )
    });
    let preferences = (max_informational, multiplexed);
    let none = matches!(
        preferences,
        (
            None,
            None | Some((None, None, None, None, None, None, None, None, None))
        )
    );
    (!none).then(|| {
        WireDigest(
            WIRE_HASHERS
                .each_ref()
                .map(|state| state.hash_one(&preferences)),
        )
    })
}

/// Whether any extension [`wire_digest`] reads is set, found in one walk of the
/// chain: most requests set none, and each separate miss walks all of it.
#[cfg(feature = "quic")]
fn has_wire_preferences(extensions: &Extensions) -> bool {
    !matches!(
        extensions.get_many_ref::<(
            QuicProfile,
            H2ClientContextParams,
            PseudoHeaderOrder,
            ClientSettingsProfile,
            CriticalStreamPreferences,
            EncoderPreferences,
            ClientControlPreferences,
            HeaderValueWhitespacePolicy,
            H2MaxQueuedInformationalBytes,
            MaxInformationalResponses,
            RefusedStreamBudget,
        )>(),
        (
            None, None, None, None, None, None, None, None, None, None, None
        )
    )
}

/// Whether any extension [`wire_digest`] reads is set, found in one walk of the
/// chain: most requests set none, and each separate miss walks all of it.
#[cfg(not(feature = "quic"))]
fn has_wire_preferences(extensions: &Extensions) -> bool {
    !matches!(
        extensions.get_many_ref::<(
            H2ClientContextParams,
            PseudoHeaderOrder,
            ClientSettingsProfile,
            CriticalStreamPreferences,
            EncoderPreferences,
            ClientControlPreferences,
            HeaderValueWhitespacePolicy,
            H2MaxQueuedInformationalBytes,
            MaxInformationalResponses,
            RefusedStreamBudget,
        )>(),
        (None, None, None, None, None, None, None, None, None, None)
    )
}

impl ConnID for HttpConnId {
    fn is_reusable(&self) -> bool {
        self.reusable
    }

    #[cfg(feature = "opentelemetry")]
    fn attributes(&self) -> impl Iterator<Item = rama_core::telemetry::opentelemetry::KeyValue> {
        self.network.attributes()
    }
}

impl ReqToConnID<ConnectRequest> for HttpConnIdentifier {
    type ID = HttpConnId;

    fn id(&self, input: &ConnectRequest) -> Result<Self::ID, BoxError> {
        let tls = input.extensions().get_ref::<TlsPoolId>().cloned();
        let forward = forwarding_proxy(input);
        let mut network = BasicConnIdentifier::new().id(input)?;
        // RFC 8441 §5, RFC 9220 §3: an HTTP/2 or HTTP/3 WebSocket is one Extended CONNECT
        // stream of its origin's ordinary connection, so it shares that connection's pool.
        if matches!(
            input.http_version(),
            Some(Version::HTTP_2 | Version::HTTP_3)
        ) {
            network.protocol = network
                .protocol
                .as_ref()
                .map(|protocol| extended_connect_pseudo_scheme(protocol).clone());
        }
        #[cfg(feature = "quic")]
        let coalescing = pool_group(input);
        #[cfg(feature = "quic")]
        if coalescing.is_some()
            && let Some(target) = &network.connector_target
        {
            network.authority = target.as_authority().into_owned().into();
        }
        let required_version = version_requirement(input, forward);
        Ok(HttpConnId {
            // A forwarded request travels on its proxy's connection, which that proxy's
            // own pool holds: it neither takes nor leaves a connection in this one.
            reusable: tls.as_ref().is_none_or(TlsPoolId::is_reusable) && forward.is_none(),
            tls,
            wire: wire_digest(input.extensions(), http1_only(input, required_version)),
            #[cfg(feature = "quic")]
            coalescing,
            network,
            required_version,
        })
    }
}

/// Whether the connection can only speak HTTP/1. Only an explicit target pins
/// it: TLS ALPN is narrowed to it too, whatever makes the connection use TLS.
fn http1_only(input: &ConnectRequest, required_version: Option<Version>) -> bool {
    let is_http1 = |version| {
        matches!(
            version,
            Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11
        )
    };
    required_version.is_some_and(is_http1) && input.target_http_version().is_some_and(is_http1)
}

#[cfg(any(feature = "quic", test))]
pub(crate) fn connection_version_requirement(input: &ConnectRequest) -> Option<Version> {
    version_requirement(input, forwarding_proxy(input))
}

/// The connection's version requirement, for the input's already resolved
/// [`forwarding_proxy`].
fn version_requirement(input: &ConnectRequest, forward: Option<&ProxyAddress>) -> Option<Version> {
    let fallback = input
        .extensions()
        .get_ref::<FallbackHttpVersion>()
        .map(|fallback| fallback.0);
    let target = input.target_http_version_with_fallback(fallback);
    let version = target.or_else(|| input.http_version());

    // An H3 request selects the H3 connector even through a custom proxy route.
    // Keep that HTTP requirement separate from the route's physical transport.
    if version == Some(Version::HTTP_3) {
        return Some(Version::HTTP_3);
    }

    let plaintext_http = input
        .target_protocol()
        .is_some_and(|protocol| protocol.is_http_based() && !protocol.is_secure());
    let secure_forward_proxy = forward.is_some_and(|proxy| proxy.protocol.is_secure());

    // HTTPS forward-proxy wire versions come from proxy-side ALPN or an
    // explicit connector policy, never from origin request metadata.
    if secure_forward_proxy {
        return None;
    }

    if plaintext_http { version } else { target }
}

/// Config used to create a multiplexing http connection pool ([`MultiplexPool`]).
///
/// Each connection serves as many concurrent requests as it advertises through
/// its [`MaxConcurrency`](rama_net::conn::MaxConcurrency) extension (1 for
/// http/1, the peer's stream limit for http/2 and http/3), unless
/// `max_streams_per_connection` is lower. A burst on a multiplexed origin waits
/// for the connections it needs instead of dialing one per request.
///
/// By default nothing is capped: connections close once idle for
/// `idle_timeout`, found by later requests to any origin, which close them in
/// the order they went idle without scanning the pool. A cap below what the
/// traffic keeps busy costs handshakes: requests queue at a connection limit,
/// and idle connections closed over an idle limit are dialed again by the
/// next ones.
///
/// Uncapped, a burst on an HTTP/1 origin dials a connection per request, each
/// holding a local port until it idles out. On a host short of ephemeral ports,
/// such as a busy proxy on Windows (16,384 by default), cap
/// `max_connections_per_id` or `max_connections_total`: a burst then waits for
/// connections, as `saturation_policy` decides, instead of dialing.
///
/// A connect failing fails the requests that waited for it, if theirs would
/// fail alike, instead of each dialing again.
#[derive(Debug, Clone)]
pub struct HttpPooledConnectorConfig {
    /// At most this many concurrent requests per connection, below what the
    /// connection allows. `None`: the peer decides.
    pub max_streams_per_connection: Option<NonZeroUsize>,
    /// At most this many connections, stored or being established, across all
    /// origins; at the limit `saturation_policy` decides. `None`: no limit.
    pub max_connections_total: Option<NonZeroUsize>,
    /// At most this many connections per origin. `None`: no limit.
    pub max_connections_per_id: Option<NonZeroUsize>,
    /// Idle connections kept per origin: more close, least recently used
    /// first. `None`: no limit.
    pub max_idle_per_id: Option<NonZeroUsize>,
    /// Idle connections kept across all origins, as `max_idle_per_id`.
    pub max_idle_total: Option<NonZeroUsize>,
    /// What a request that needs a new connection does at a connection limit.
    pub saturation_policy: SaturationPolicy,
    /// How long a request waits for connections being established before it
    /// dials its own, limits permitting. `None`: it waits for them, until
    /// `wait_for_pool_timeout`.
    pub max_wait_before_dial: Option<Duration>,
    /// At most this many connections being established per origin at once,
    /// as browsers open few per host: a burst on an HTTP/1 origin then dials
    /// this many at a time. `None`: a burst dials what it needs.
    pub max_connecting_per_id: Option<NonZeroUsize>,
    /// How a connection is chosen among several that can serve a request.
    pub selection: MuxSelection,
    /// Connections idle (no active streams) for longer than this are dropped,
    /// as the pool notices: when a request asks it for a connection. One used
    /// again since the pool last looked at it may go up to this much later.
    /// 90 s by default, as established clients do: peers tend to close idle
    /// connections sooner than that.
    pub idle_timeout: Option<Duration>,
    /// How long a request waits for the pool to hand out a connection, and
    /// again for a new connection to admit it; a request waiting for another's
    /// new connection dials its own by then. The handshake is not bounded by
    /// it. A request's own timeout applies by dropping the request, which
    /// leaves nothing behind in the pool.
    pub wait_for_pool_timeout: Option<Duration>,
    /// Drain HTTP/1 response bodies dropped before their end, within these
    /// limits, so their connection can be reused instead of closed: see
    /// [`Http1BodyDrainConfig`]. Enabled with its defaults; `None` closes such
    /// connections right away. Applied by [`Self::build_connector`] (or a
    /// [`BindBodyToConnLayer`] of one's own), not by [`Self::build_pool`].
    pub http1_body_drain: Option<Http1BodyDrainConfig>,
}

/// Streams to expect of a connection before the pool saw any multiplex: the
/// least RFC 9113 recommends a peer to allow.
const EXPECTED_STREAMS: NonZeroUsize = NonZeroUsize::new(100).unwrap();

/// The [streams hint](MultiplexPool::with_streams_hint) of a pool of any id:
/// a request that targets or speaks HTTP/2 or HTTP/3, as gRPC does, likely
/// shares a connection. Only a guess: HTTP/1 does not multiplex.
fn expected_streams_by_version<ID>(_: &ID, input: &Extensions) -> Option<NonZeroUsize> {
    multiplexing_version(input)
        .unwrap_or(false)
        .then_some(EXPECTED_STREAMS)
}

/// Whether the version a request targets, else speaks, multiplexes; `None`
/// if it names none.
fn multiplexing_version(input: &Extensions) -> Option<bool> {
    let version = input
        .get_ref::<TargetHttpVersion>()
        .map(|target| target.0)
        .or_else(|| {
            input
                .get_ref::<HttpRequestVersion>()
                .map(|version| version.0)
        })?;
    Some(matches!(version, Version::HTTP_2 | Version::HTTP_3))
}

/// The streams hint of [`HttpConnId`]s: as [`expected_streams_by_version`],
/// and, for a request that pins no version, a secure HTTP origin may multiplex
/// too, as browsers find out: its TLS offers `h2` by ALPN (RFC 9113 §3.2),
/// unless the request sets an offer without it. So a cold burst there waits
/// for a few connects, which fan out at once if they turn out HTTP/1.
fn expected_streams(id: &HttpConnId, input: &Extensions) -> Option<NonZeroUsize> {
    if let Some(target) = input.get_ref::<TargetHttpVersion>() {
        return matches!(target.0, Version::HTTP_2 | Version::HTTP_3).then_some(EXPECTED_STREAMS);
    }
    let alpn_h2 = match input.get_ref::<TlsAlpn>() {
        Some(alpn) => alpn.0.contains(&ApplicationProtocol::HTTP_2),
        None => id
            .network
            .protocol
            .as_ref()
            .is_some_and(|protocol| protocol.is_http() && protocol.is_secure()),
    };
    (alpn_h2 || multiplexing_version(input).unwrap_or(false)).then_some(EXPECTED_STREAMS)
}

impl Default for HttpPooledConnectorConfig {
    fn default() -> Self {
        Self {
            max_streams_per_connection: None,
            max_connections_total: None,
            max_connections_per_id: None,
            max_idle_per_id: None,
            max_idle_total: None,
            saturation_policy: SaturationPolicy::default(),
            max_wait_before_dial: None,
            max_connecting_per_id: None,
            selection: MuxSelection::default(),
            idle_timeout: Some(Duration::from_secs(90)),
            wait_for_pool_timeout: Some(Duration::from_mins(2)),
            http1_body_drain: Some(Http1BodyDrainConfig::default()),
        }
    }
}

impl HttpPooledConnectorConfig {
    /// The pool this config describes, for a [`PooledConnector`] of one's own:
    /// `wait_for_pool_timeout` is the connector's, not the pool's. With `ID`
    /// opaque, its streams hint goes only by the version a request targets or
    /// speaks; [`Self::build_connector`] also expects a secure HTTP origin to
    /// multiplex, as its TLS offers `h2`.
    ///
    /// This is the generic pool only: binding response bodies to their
    /// connection, and draining abandoned HTTP/1 bodies (`http1_body_drain`),
    /// is done by [`Self::build_connector`] or a [`BindBodyToConnLayer`]
    /// placed directly above the pooled connector.
    #[must_use]
    pub fn build_pool<C, ID>(&self) -> MultiplexPool<C, ID> {
        MultiplexPool::new()
            .maybe_with_max_streams_per_connection(self.max_streams_per_connection)
            .maybe_with_max_connections_total(self.max_connections_total)
            .maybe_with_max_connections_per_id(self.max_connections_per_id)
            .maybe_with_max_idle_per_id(self.max_idle_per_id)
            .maybe_with_max_idle_total(self.max_idle_total)
            .with_saturation_policy(self.saturation_policy)
            .maybe_with_max_wait_before_dial(self.max_wait_before_dial)
            .maybe_with_max_connecting_per_id(self.max_connecting_per_id)
            .with_selection(self.selection)
            .with_streams_hint(expected_streams_by_version::<ID>)
            .maybe_with_idle_timeout(self.idle_timeout)
    }

    /// Build a pooled HTTP connector around `inner`.
    ///
    /// The connector only adds body binding and pool lookup. HTTP request
    /// adaptation and proxy-route selection remain independently composable
    /// services and can be layered around the returned connector when needed.
    /// The pool belongs to one fixed connector policy, including TLS defaults
    /// and native hooks. Retire it before changing that policy or mutable hook
    /// behavior. Transport connectors publish their request compatibility rules
    /// as connection metadata. Custom identifiers may further partition routes
    /// through [`Self::build_connector_with_identifier`].
    ///
    /// A pool injected through request extensions must obey the same fixed-policy
    /// contract. Share it only between compatible connectors, or supply a custom
    /// connection ID that separates their policies.
    ///
    /// The returned connector wraps each pooled connection in
    /// [`BindBodyToConn`](super::BindBodyToConn), so the pool only frees/reuses a
    /// connection once its response body has been consumed, not at response
    /// headers. An HTTP/1 response body dropped before its end is drained in
    /// the background as `http1_body_drain` allows, keeping its connection
    /// checked out until then; all clones of the returned connector share
    /// its limit of concurrent drains.
    ///
    /// Warning: the connection returned by this pool should only be used for a single
    /// request. Every request should go through the connector stack again, and will
    /// receive a new or reused connection (maybe multiplexed) of its own.
    pub fn build_connector<S>(self, inner: S) -> HttpPooledConnector<S>
    where
        S: ConnectorService<ConnectRequest>,
    {
        self.build_connector_with_identifier(inner, HttpConnIdentifier::new())
    }

    /// Build a pool with a custom identifier for the fixed policy of `inner`.
    pub fn build_connector_with_identifier<S, R>(
        self,
        inner: S,
        identifier: R,
    ) -> HttpPooledConnector<S, R>
    where
        S: ConnectorService<ConnectRequest>,
        R: ReqToConnID<ConnectRequest, ID = HttpConnId>,
    {
        let pool = self.build_pool().with_streams_hint(expected_streams);
        let connector = PooledConnector::new(inner, pool, identifier)
            .maybe_with_wait_for_pool_timeout(self.wait_for_pool_timeout);
        BindBodyToConnLayer::new()
            .maybe_with_http1_body_drain(self.http1_body_drain)
            .into_layer(connector)
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::num::NonZeroUsize;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use rama_core::bytes::Bytes;
    use rama_core::error::{BoxError, BoxErrorExt as _};
    use rama_core::extensions::{Extensions, ExtensionsRef};
    use rama_core::futures::stream;
    use rama_core::graceful::WeakScope;
    use rama_core::service::service_fn;
    use rama_core::{Layer, Service, ServiceInput};
    use rama_http::io::upgrade::handle_upgrade;
    use rama_http_core::h2::RateBudget;
    use rama_http_types::body::util::BodyExt as _;
    use rama_http_types::proto::HeaderValueWhitespacePolicy;
    use rama_http_types::proto::h2::{PseudoHeader, PseudoHeaderOrder};
    use rama_http_types::proto::h3::{
        ClientSettingsProfile, FrameType, SettingId, Settings,
        control::{ClientControlFrame, ClientControlPreferences},
        critical_streams::{Preferences as CriticalStreamPreferences, Startup},
        qpack::EncoderPreferences,
    };
    use rama_http_types::proxy::PlaintextHttpProxyMode;
    use rama_http_types::{Body, HeaderValue, Method, Request, Response, StatusCode, Version};
    use rama_net::address::{HostWithPort, ProxyAddress, ProxyProtocol};
    use rama_net::client::pool::{
        BasicConnIdentifier, ConnID as _, MultiplexPool, MuxSelection, PooledConnector,
        ReqToConnID, SaturationPolicy,
    };
    use rama_net::client::{
        ConnectRequest, ConnectionError, ConnectionErrorKind, ConnectorService,
        ConnectorTransportProtocol, EstablishedClientConnection, EstablishedProxyRoute, ProxyRoute,
        ProxyRoutes, ProxyRoutesConnector,
    };
    use rama_net::conn::{ConnectionHealth, ConnectionHealthWatcher};
    use rama_net::http::{HttpRequestVersion, TargetHttpVersion};
    use rama_net::test_utils::client::{MockConnectorService, MockSocket};
    use rama_net::{HttpVersionInputExt, Protocol, transport::TransportProtocol};
    #[cfg(feature = "quic")]
    use rama_quic_proto::profile::QuicProfile;
    use rama_tls::client::{ServerVerifyMode, TlsPoolId, TlsServerVerify};
    use rama_utils::octets::kib;
    use tokio::time::sleep;

    use super::{
        FallbackHttpVersion, H2MaxQueuedInformationalBytes, Http1BodyDrainConfig,
        HttpConnIdentifier, HttpPooledConnector, HttpPooledConnectorConfig,
        MaxInformationalResponses, RefusedStreamBudget, connection_version_requirement,
        expected_streams,
    };
    use crate::client::proxy::layer::HttpConnectProxyConnectorLayer;
    use crate::client::{HttpConnectRequestAdapter, HttpConnectorLayer};
    use crate::server::HttpServer;
    use rama_net::tls::{TlsAlpn, TlsRequired};

    fn create_test_request(version: Version) -> Request {
        Request::builder()
            .uri("http://www.example.com")
            .version(version)
            .body(Body::from("a random request body"))
            .unwrap()
    }

    fn build_test_connector<S>(
        config: HttpPooledConnectorConfig,
        inner: S,
    ) -> HttpConnectRequestAdapter<HttpPooledConnector<S>>
    where
        S: ConnectorService<ConnectRequest>,
    {
        HttpConnectRequestAdapter::new(config.build_connector(inner))
    }

    /// The hint of a request to `protocol`, after `setup` sets its extensions.
    fn hint(protocol: Protocol, setup: impl FnOnce(&Extensions)) -> Option<NonZeroUsize> {
        let authority = if protocol.is_secure() {
            HostWithPort::example_domain_https()
        } else {
            HostWithPort::example_domain_http()
        };
        let input = ConnectRequest::new(authority).with_application_protocol(protocol);
        setup(&input.extensions);
        let id = HttpConnIdentifier::new().id(&input).unwrap();
        expected_streams(&id, &input.extensions)
    }

    #[test]
    fn a_pool_id_debug_keeps_proxy_credentials_out() {
        let input = ConnectRequest::new(HostWithPort::example_domain_https())
            .with_application_protocol(Protocol::HTTPS);
        input.extensions.insert(ProxyRoute::Proxy(
            "http://user:pw-secret@p:8080".parse().unwrap(),
        ));

        let id = HttpConnIdentifier::new().id(&input).unwrap();
        let debug = format!("{id:?}");
        assert!(debug.contains("8080"), "{debug}");
        assert!(debug.contains("\"user\""), "{debug}");
        assert!(!debug.contains("pw-secret"), "{debug}");
    }

    #[test]
    fn a_secure_http_request_without_a_pin_may_multiplex() {
        let ask = |version| move |ext: &Extensions| _ = ext.insert(HttpRequestVersion(version));
        assert!(
            hint(Protocol::HTTPS, ask(Version::HTTP_11)).is_some(),
            "ALPN offers h2"
        );
        assert!(
            hint(Protocol::HTTP, ask(Version::HTTP_11)).is_none(),
            "no ALPN"
        );
        assert!(
            hint(Protocol::HTTP, ask(Version::HTTP_2)).is_some(),
            "prior knowledge"
        );
        assert!(
            hint(Protocol::WSS, ask(Version::HTTP_11)).is_none(),
            "a WebSocket offers http/1.1"
        );
        assert!(
            hint(Protocol::HTTPS, |ext| {
                ext.insert(HttpRequestVersion(Version::HTTP_11));
                ext.insert(TargetHttpVersion(Version::HTTP_11));
            })
            .is_none(),
            "pinned to HTTP/1.1"
        );
        assert!(
            hint(Protocol::HTTPS, |ext| {
                ext.insert(TlsAlpn::http_1());
            })
            .is_none(),
            "an offer without h2"
        );
        assert!(
            hint(Protocol::HTTPS, |ext| {
                ext.insert(TlsAlpn::http_auto());
            })
            .is_some(),
            "an offer of h2"
        );
    }

    #[test]
    fn fixed_custom_connector_policy_and_explicit_identity() {
        let input = ConnectRequest::new(HostWithPort::example_domain_https())
            .with_application_protocol(Protocol::HTTPS);
        let identifier = HttpConnIdentifier::new();
        let baseline = identifier.id(&input).unwrap();
        assert!(baseline.is_reusable());
        input.extensions.insert(
            TlsPoolId::builder()
                .with_verify(&TlsServerVerify(ServerVerifyMode::Disable))
                .build()
                .unwrap(),
        );
        let customized = identifier.id(&input).unwrap();
        assert!(customized.is_reusable());
        assert_ne!(baseline, customized);
        assert_eq!(customized, identifier.id(&input).unwrap());
        input.extensions.insert(TlsPoolId::non_reusable());
        assert!(!identifier.id(&input).unwrap().is_reusable());
    }
    #[test]
    fn explicit_connector_target_never_reuses_forward_proxy() {
        use rama_core::Fork as _;
        let plaintext = ConnectRequest::new(HostWithPort::example_domain_http())
            .with_application_protocol(rama_net::Protocol::HTTP);
        let secure = plaintext.fork();
        secure
            .extensions()
            .insert(rama_net::client::ConnectorTarget::Authority(
                "alt.example:443".parse().unwrap(),
            ));
        let ids = HttpConnIdentifier::new();
        assert_ne!(ids.id(&plaintext).unwrap(), ids.id(&secure).unwrap());
        let proxy: ProxyAddress = "http://proxy.example:8080".parse().unwrap();
        plaintext
            .extensions()
            .insert(ProxyRoute::Proxy(proxy.clone()));
        secure.extensions().insert(ProxyRoute::Proxy(proxy));
        assert!(!ids.id(&plaintext).unwrap().is_reusable());
        assert!(ids.id(&secure).unwrap().is_reusable());
    }

    #[test]
    fn connection_id_uses_only_the_selected_proxy_route() {
        let request = Request::builder()
            .uri("https://example.com")
            .body(())
            .unwrap();

        let unconfigured_id = BasicConnIdentifier::new().id(&request).unwrap();
        assert_eq!(unconfigured_id.proxy_address, None);

        request.extensions().insert(ProxyRoute::Direct);
        let direct_id = BasicConnIdentifier::new().id(&request).unwrap();
        assert_eq!(direct_id.proxy_address, None);
        assert_ne!(unconfigured_id, direct_id);

        let proxy_address = ProxyAddress {
            protocol: ProxyProtocol::HTTP,
            address: HostWithPort::example_domain_http().into(),
            credential: None,
        };
        request
            .extensions()
            .insert(ProxyRoute::Proxy(proxy_address.clone()));

        let proxied_id = BasicConnIdentifier::new().id(&request).unwrap();
        assert_eq!(proxied_id.proxy_address, Some(proxy_address));
    }

    #[test]
    fn http_connection_id_separates_plaintext_wire_versions() {
        for proxy in [
            None,
            Some("http://proxy.example:8080".parse::<ProxyAddress>().unwrap()),
            Some(
                "socks5://proxy.example:1080"
                    .parse::<ProxyAddress>()
                    .unwrap(),
            ),
        ] {
            let ids = [Version::HTTP_11, Version::HTTP_2].map(|version| {
                let input = ConnectRequest::new(HostWithPort::example_domain_http())
                    .with_application_protocol(Protocol::HTTP);
                input.extensions.insert(HttpRequestVersion(version));
                if let Some(proxy) = proxy.clone() {
                    input.extensions.insert(ProxyRoute::Proxy(proxy));
                }
                HttpConnIdentifier::new().id(&input).unwrap()
            });
            assert_ne!(ids[0], ids[1]);
        }
    }

    #[test]
    fn http_connection_id_preserves_the_selected_physical_transport() {
        for proxy in [
            None,
            Some("http://proxy.example:8080"),
            Some("https://proxy.example:8443"),
            Some("socks5://proxy.example:1080"),
        ] {
            for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
                for logical in [
                    None,
                    Some(TransportProtocol::Tcp),
                    Some(TransportProtocol::Udp),
                ] {
                    for physical in [
                        None,
                        Some(TransportProtocol::Tcp),
                        Some(TransportProtocol::Udp),
                    ] {
                        let input = ConnectRequest::new(HostWithPort::example_domain_http())
                            .with_application_protocol(Protocol::HTTP)
                            .maybe_with_transport_protocol(logical);
                        input.extensions.insert(HttpRequestVersion(version));
                        if let Some(proxy) = proxy {
                            input
                                .extensions
                                .insert(ProxyRoute::Proxy(proxy.parse().unwrap()));
                        }
                        if let Some(physical) = physical {
                            input
                                .extensions
                                .insert(ConnectorTransportProtocol(physical));
                        }

                        let id = HttpConnIdentifier::new().id(&input).unwrap();
                        assert_eq!(
                            id.network.connector_transport_protocol,
                            physical.or(logical)
                        );
                        assert_eq!(id.network, BasicConnIdentifier::new().id(&input).unwrap());
                    }
                }
            }
        }
    }

    #[test]
    fn h3_proxy_identity_is_separate_even_with_the_same_physical_transport() {
        let request = || {
            let input = ConnectRequest::new(HostWithPort::example_domain_http())
                .with_application_protocol(Protocol::HTTP)
                .with_transport_protocol(TransportProtocol::Tcp);
            input.extensions.insert(ProxyRoute::Proxy(
                "https://proxy.example:8443".parse().unwrap(),
            ));
            input
        };
        let ordinary = request();
        ordinary
            .extensions
            .insert(HttpRequestVersion(Version::HTTP_2));
        let baseline = HttpConnIdentifier::new().id(&ordinary).unwrap();

        for (target, fallback, requested) in [
            (Some(Version::HTTP_3), None, Version::HTTP_11),
            (None, Some(Version::HTTP_3), Version::HTTP_11),
            (None, None, Version::HTTP_3),
        ] {
            let input = request();
            input.extensions.insert(HttpRequestVersion(requested));
            if let Some(target) = target {
                input.extensions.insert(TargetHttpVersion(target));
            }
            if let Some(fallback) = fallback {
                input.extensions.insert(FallbackHttpVersion(fallback));
            }

            let id = HttpConnIdentifier::new().id(&input).unwrap();
            assert_eq!(id.network, baseline.network);
            assert_eq!(id.required_version, Some(Version::HTTP_3));
            assert_ne!(id, baseline);

            // An explicit target takes precedence over request and fallback versions.
            input.extensions.insert(TargetHttpVersion(Version::HTTP_2));
            let target_only = request();
            target_only
                .extensions
                .insert(TargetHttpVersion(Version::HTTP_2));
            assert_eq!(
                HttpConnIdentifier::new().id(&input).unwrap(),
                HttpConnIdentifier::new().id(&target_only).unwrap()
            );
        }
    }

    #[test]
    fn http1_connection_id_ignores_h2_wire_preferences() {
        let id = |version: Version, order: [PseudoHeader; 4]| {
            let input = ConnectRequest::new(HostWithPort::example_domain_http())
                .with_application_protocol(Protocol::HTTP);
            input.extensions.insert(TargetHttpVersion(version));
            input
                .extensions
                .insert(order.into_iter().collect::<PseudoHeaderOrder>());
            HttpConnIdentifier::new().id(&input).unwrap()
        };
        let browser = [
            PseudoHeader::Method,
            PseudoHeader::Authority,
            PseudoHeader::Scheme,
            PseudoHeader::Path,
        ];
        let other = [
            PseudoHeader::Method,
            PseudoHeader::Scheme,
            PseudoHeader::Path,
            PseudoHeader::Authority,
        ];

        assert_eq!(id(Version::HTTP_11, browser), id(Version::HTTP_11, other));
        assert_ne!(id(Version::HTTP_2, browser), id(Version::HTTP_2, other));
    }

    #[test]
    fn connection_id_separates_header_value_whitespace_policies() {
        let id = |version: Version, policy: Option<HeaderValueWhitespacePolicy>| {
            let input = ConnectRequest::new(HostWithPort::example_domain_https())
                .with_application_protocol(Protocol::HTTPS);
            input.extensions.insert(TargetHttpVersion(version));
            if let Some(policy) = policy {
                input.extensions.insert(policy);
            }
            HttpConnIdentifier::new().id(&input).unwrap()
        };
        for version in [Version::HTTP_2, Version::HTTP_3] {
            let strict = id(version, Some(HeaderValueWhitespacePolicy::STRICT));
            let preserve = id(version, Some(HeaderValueWhitespacePolicy::PRESERVE));
            assert_ne!(strict, preserve, "{version:?}");
            assert_ne!(id(version, None), preserve, "{version:?}");
            assert_eq!(
                preserve,
                id(version, Some(HeaderValueWhitespacePolicy::PRESERVE))
            );
        }
        // HTTP/1 has no such policy to keep apart.
        assert_eq!(
            id(Version::HTTP_11, None),
            id(
                Version::HTTP_11,
                Some(HeaderValueWhitespacePolicy::PRESERVE)
            )
        );
    }

    #[test]
    fn connection_id_separates_response_limits() {
        let id = |version: Version, setup: &dyn Fn(&Extensions)| {
            let input = ConnectRequest::new(HostWithPort::example_domain_https())
                .with_application_protocol(Protocol::HTTPS);
            input.extensions.insert(TargetHttpVersion(version));
            setup(&input.extensions);
            HttpConnIdentifier::new().id(&input).unwrap()
        };
        let max = |version, max| {
            id(version, &move |extensions: &Extensions| {
                extensions.insert(MaxInformationalResponses(max));
            })
        };
        let queued = |version, bytes| {
            id(version, &move |extensions: &Extensions| {
                extensions.insert(H2MaxQueuedInformationalBytes(bytes));
            })
        };
        assert_ne!(queued(Version::HTTP_2, 84), queued(Version::HTTP_2, 126));
        assert_ne!(queued(Version::HTTP_2, 84), id(Version::HTTP_2, &|_| {}));
        assert_eq!(queued(Version::HTTP_11, 84), queued(Version::HTTP_11, 126));
        let budget = |version, budget| {
            id(version, &move |extensions: &Extensions| {
                extensions.insert(RefusedStreamBudget(budget));
            })
        };
        for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
            assert_ne!(max(version, 8), max(version, 64), "{version:?}");
            assert_ne!(max(version, 8), id(version, &|_| {}), "{version:?}");
            assert_eq!(max(version, 8), max(version, 8), "{version:?}");
        }
        let lifetime = Some(RateBudget::lifetime(10));
        for version in [Version::HTTP_2, Version::HTTP_3] {
            assert_ne!(
                budget(version, None),
                budget(version, lifetime),
                "{version:?}"
            );
            assert_eq!(budget(version, lifetime), budget(version, lifetime));
        }
        // HTTP/1 ends its connection on what the budget counts.
        assert_eq!(
            budget(Version::HTTP_11, None),
            budget(Version::HTTP_11, lifetime)
        );
    }

    #[test]
    fn fallback_http1_connection_id_keeps_h2_wire_preferences() {
        // TLS by scheme, and TLS a plaintext scheme is made to use.
        for (host, protocol, tls_required) in [
            (HostWithPort::example_domain_https(), Protocol::HTTPS, false),
            (HostWithPort::example_domain_http(), Protocol::HTTP, true),
        ] {
            let id = |order: [PseudoHeader; 2]| {
                let input =
                    ConnectRequest::new(host.clone()).with_application_protocol(protocol.clone());
                input
                    .extensions
                    .insert(FallbackHttpVersion(Version::HTTP_11));
                if tls_required {
                    input.extensions.insert(TlsRequired::new());
                }
                input
                    .extensions
                    .insert(order.into_iter().collect::<PseudoHeaderOrder>());
                HttpConnIdentifier::new().id(&input).unwrap()
            };

            // ALPN may still pick HTTP/2, so the wire preferences still split the pool.
            assert_ne!(
                id([PseudoHeader::Method, PseudoHeader::Path]),
                id([PseudoHeader::Path, PseudoHeader::Method]),
                "{protocol:?}"
            );
        }
    }

    #[test]
    fn http_connection_id_uses_only_physical_version_requirements() {
        let secure_proxy: ProxyAddress = "https://proxy.example:8443".parse().unwrap();
        let secure_forward_ids = [
            (Version::HTTP_11, TransportProtocol::Tcp),
            (Version::HTTP_2, TransportProtocol::Tcp),
            (Version::HTTP_3, TransportProtocol::Udp),
        ]
        .map(|(version, transport)| {
            let input = ConnectRequest::new(HostWithPort::example_domain_http())
                .with_application_protocol(Protocol::HTTP)
                .with_transport_protocol(transport);
            input.extensions.insert(HttpRequestVersion(version));
            input
                .extensions
                .insert(ProxyRoute::Proxy(secure_proxy.clone()));
            HttpConnIdentifier::new().id(&input).unwrap()
        });
        assert_eq!(secure_forward_ids[0], secure_forward_ids[1]);
        // H3 retains its HTTP requirement independently of the physical transport.
        assert_ne!(secure_forward_ids[1], secure_forward_ids[2]);

        let explicit_ids = [Version::HTTP_11, Version::HTTP_2].map(|version| {
            let input = ConnectRequest::new(HostWithPort::example_domain_https())
                .with_application_protocol(Protocol::HTTPS);
            input.extensions.insert(TargetHttpVersion(version));
            HttpConnIdentifier::new().id(&input).unwrap()
        });
        assert_ne!(explicit_ids[0], explicit_ids[1]);
    }

    #[test]
    fn http_connection_id_separates_forward_and_forced_tunnel_modes() {
        for proxy in [
            "http://proxy.example:8080".parse::<ProxyAddress>().unwrap(),
            "https://proxy.example:8443"
                .parse::<ProxyAddress>()
                .unwrap(),
        ] {
            let make_id = |tunnel| {
                let input = ConnectRequest::new(HostWithPort::example_domain_http())
                    .with_application_protocol(Protocol::HTTP);
                input
                    .extensions
                    .insert(HttpRequestVersion(Version::HTTP_11));
                input.extensions.insert(ProxyRoute::Proxy(proxy.clone()));
                if tunnel {
                    input.extensions.insert(PlaintextHttpProxyMode::Tunnel);
                }
                HttpConnIdentifier::new().id(&input).unwrap()
            };

            assert_ne!(make_id(false), make_id(true));
        }
    }

    #[test]
    fn only_a_forwarded_request_skips_the_pool() {
        let reusable = |application: Protocol, proxy: Option<&str>, tunnel: bool| {
            let input = ConnectRequest::new(HostWithPort::example_domain_http())
                .with_application_protocol(application);
            if let Some(proxy) = proxy {
                input
                    .extensions
                    .insert(ProxyRoute::Proxy(proxy.parse::<ProxyAddress>().unwrap()));
            }
            if tunnel {
                input.extensions.insert(PlaintextHttpProxyMode::Tunnel);
            }
            HttpConnIdentifier::new().id(&input).unwrap().is_reusable()
        };

        assert!(!reusable(
            Protocol::HTTP,
            Some("http://proxy.example:8080"),
            false
        ));
        assert!(reusable(
            Protocol::HTTP,
            Some("http://proxy.example:8080"),
            true
        ));
        assert!(reusable(
            Protocol::HTTPS,
            Some("http://proxy.example:8080"),
            false
        ));
        assert!(reusable(
            Protocol::HTTP,
            Some("socks5://proxy.example:1080"),
            false
        ));
        assert!(reusable(Protocol::HTTP, None, false));
    }

    #[test]
    fn websockets_share_the_pool_of_their_http_origin_only_when_multiplexed() {
        let id = |protocol: Protocol, version: Version| {
            let input = ConnectRequest::new(HostWithPort::example_domain_https())
                .with_application_protocol(protocol);
            input.extensions.insert(HttpRequestVersion(version));
            HttpConnIdentifier::new().id(&input).unwrap()
        };
        for (socket, origin) in [
            (Protocol::WSS, Protocol::HTTPS),
            (Protocol::WS, Protocol::HTTP),
        ] {
            for version in [Version::HTTP_2, Version::HTTP_3] {
                assert_eq!(id(socket.clone(), version), id(origin.clone(), version));
            }
            // An HTTP/1.1 upgrade takes over its connection; it keeps its own pool.
            assert_ne!(id(socket, Version::HTTP_11), id(origin, Version::HTTP_11));
        }
    }

    #[test]
    fn connection_version_requirement_uses_only_physical_wire_constraints() {
        for application in [Protocol::HTTPS, Protocol::from_static("custom")] {
            let input = ConnectRequest::new(HostWithPort::example_domain_http())
                .with_application_protocol(application);
            input.extensions.insert(HttpRequestVersion(Version::HTTP_2));
            assert_eq!(connection_version_requirement(&input), None);
        }

        let secure_forward = ConnectRequest::new(HostWithPort::example_domain_http())
            .with_application_protocol(Protocol::HTTP);
        secure_forward
            .extensions
            .insert(HttpRequestVersion(Version::HTTP_2));
        secure_forward.extensions.insert(ProxyRoute::Proxy(
            "https://proxy.example:8443"
                .parse::<ProxyAddress>()
                .unwrap(),
        ));
        assert_eq!(connection_version_requirement(&secure_forward), None);

        for version in [Version::HTTP_11, Version::HTTP_2] {
            let tunnel = ConnectRequest::new(HostWithPort::example_domain_http())
                .with_application_protocol(Protocol::HTTP);
            tunnel.extensions.insert(PlaintextHttpProxyMode::Tunnel);
            tunnel.extensions.insert(TargetHttpVersion(version));
            tunnel.extensions.insert(ProxyRoute::Proxy(
                "https://proxy.example:8443"
                    .parse::<ProxyAddress>()
                    .unwrap(),
            ));
            assert_eq!(connection_version_requirement(&tunnel), Some(version));
        }
    }

    fn proxy_route(name: &str) -> ProxyRoute {
        ProxyRoute::Proxy(
            format!("http://{name}.example:8080")
                .parse::<ProxyAddress>()
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn route_order_checks_pool_per_selected_route() {
        let attempts = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let inner = service_fn({
            let attempts = attempts.clone();
            move |input: ConnectRequest| {
                let attempts = attempts.clone();
                async move {
                    let route = input.extensions.get_ref::<ProxyRoute>().unwrap();
                    let name = route
                        .proxy_address()
                        .map(|proxy| proxy.address.host().to_string())
                        .unwrap_or_else(|| "DIRECT".to_owned());
                    attempts.lock().push(name.clone());

                    if name == "c.example" {
                        Ok(EstablishedClientConnection {
                            input,
                            conn: ServiceInput::new(()),
                        })
                    } else {
                        Err(ConnectionError::transport(
                            BoxError::from_static_str("route unavailable"),
                            ConnectionErrorKind::Unavailable,
                        ))
                    }
                }
            }
        });
        let pool = MultiplexPool::new()
            .with_max_streams_per_connection(NonZeroUsize::new(10).unwrap())
            .with_max_connections_total(NonZeroUsize::new(10).unwrap());
        let pooled = PooledConnector::new(inner, pool, BasicConnIdentifier::new());
        let connector = ProxyRoutesConnector::new(pooled);

        let first = ConnectRequest::new(HostWithPort::example_domain_https())
            .with_application_protocol(Protocol::HTTPS);
        first.extensions.insert(ProxyRoutes::new([
            proxy_route("a"),
            proxy_route("b"),
            proxy_route("c"),
        ]));
        let established = connector.serve(first).await.unwrap();
        assert_eq!(
            established
                .input
                .extensions
                .get_ref::<ProxyRoute>()
                .unwrap(),
            &proxy_route("c")
        );
        drop(established.conn);

        // Route a is still preferred and attempted first. Route c then reuses
        // the existing pooled connection instead of calling the inner connector.
        let second = ConnectRequest::new(HostWithPort::example_domain_https())
            .with_application_protocol(Protocol::HTTPS);
        second
            .extensions
            .insert(ProxyRoutes::new([proxy_route("a"), proxy_route("c")]));
        drop(connector.serve(second).await.unwrap().conn);

        // A later request selecting only c shares the exact same pool identity.
        let third = ConnectRequest::new(HostWithPort::example_domain_https())
            .with_application_protocol(Protocol::HTTPS);
        third.extensions.insert(proxy_route("c"));
        drop(connector.serve(third).await.unwrap().conn);

        assert_eq!(
            attempts.lock().as_slice(),
            ["a.example", "b.example", "c.example", "a.example"]
        );
    }

    #[tokio::test]
    async fn pooled_tunnel_does_not_reuse_http2_for_http3() {
        for proxy in [
            "http://proxy.example:8080",
            "https://proxy.example:8443",
            "socks5://proxy.example:1080",
        ] {
            let attempts = Arc::new(AtomicUsize::new(0));
            let inner = service_fn({
                let attempts = Arc::clone(&attempts);
                move |input: ConnectRequest| {
                    let attempts = Arc::clone(&attempts);
                    async move {
                        attempts.fetch_add(1, Ordering::Relaxed);
                        if input.http_version() == Some(Version::HTTP_3) {
                            Err(ConnectionError::local(
                                BoxError::from_static_str("HTTP/3 tunnel unsupported"),
                                ConnectionErrorKind::InvalidInput,
                            ))
                        } else {
                            Ok(EstablishedClientConnection {
                                input,
                                conn: ServiceInput::new(()),
                            })
                        }
                    }
                }
            });
            let pool = MultiplexPool::new()
                .with_max_streams_per_connection(NonZeroUsize::new(10).unwrap())
                .with_max_connections_total(NonZeroUsize::new(10).unwrap());
            let connector = PooledConnector::new(inner, pool, HttpConnIdentifier::new());
            let proxy: ProxyAddress = proxy.parse().unwrap();

            let first = ConnectRequest::new(HostWithPort::example_domain_https())
                .with_application_protocol(Protocol::HTTPS)
                .with_transport_protocol(TransportProtocol::Tcp);
            first.extensions.insert(HttpRequestVersion(Version::HTTP_2));
            first.extensions.insert(ProxyRoute::Proxy(proxy.clone()));
            drop(connector.serve(first).await.unwrap().conn);

            let second = ConnectRequest::new(HostWithPort::example_domain_https())
                .with_application_protocol(Protocol::HTTPS)
                .with_transport_protocol(TransportProtocol::Udp);
            second
                .extensions
                .insert(HttpRequestVersion(Version::HTTP_3));
            second.extensions.insert(ProxyRoute::Proxy(proxy));
            let error = connector.serve(second).await.unwrap_err();

            assert_eq!(error.kind(), ConnectionErrorKind::InvalidInput);
            assert_eq!(attempts.load(Ordering::Relaxed), 2);
        }
    }

    /// A mock connector whose every backend connection runs an `HttpServer` that
    /// tags each response with `x-conn-id` (which backend connection served it) and
    /// `x-resp-id` (how many requests that connection has served so far). The
    /// per-connection id is read from a header, so it can be asserted without
    /// draining the (possibly still in-flight) response body.
    fn tagging_mock_connector() -> impl ConnectorService<
        ConnectRequest,
        Connection: Service<Request, Output = Response, Error = BoxError> + ExtensionsRef,
    > {
        let conns = Arc::new(AtomicUsize::new(0));
        HttpConnectorLayer::default().into_layer(MockConnectorService::new(move || {
            let conn_id = conns.fetch_add(1, Ordering::Relaxed);
            let resps = Arc::new(AtomicUsize::new(0));
            HttpServer::auto(WeakScope::detached()).service(service_fn(move |_req: Request| {
                let resps = resps.clone();
                async move {
                    let resp_id = resps.fetch_add(1, Ordering::Relaxed);
                    let mut resp = Response::new(Body::from("ok"));
                    let headers = resp.headers_mut();
                    headers.insert("x-conn-id", HeaderValue::from(conn_id as u64));
                    headers.insert("x-resp-id", HeaderValue::from(resp_id as u64));
                    Ok::<_, Infallible>(resp)
                }
            }))
        }))
    }

    fn conn_id(resp: &Response) -> u64 {
        resp.headers()
            .get("x-conn-id")
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    #[tokio::test]
    async fn pool_keeps_h2_connection_in_use_until_response_body_consumed() {
        let connector = build_test_connector(
            HttpPooledConnectorConfig {
                max_streams_per_connection: NonZeroUsize::new(1),
                max_connections_total: NonZeroUsize::new(4),
                ..Default::default()
            },
            tagging_mock_connector(),
        );

        let req = || create_test_request(Version::HTTP_2);

        // Serve req1 but hold its (still-streaming) response body: the connection is
        // moved into that body, so it is logically still in use.
        let est1 = connector.serve(req()).await.unwrap();
        let resp1 = est1.conn.serve(req()).await.unwrap();
        drop(est1);

        // req2 must therefore land on a NEW connection (cap = 1, conn 0 busy).
        let est2 = connector.serve(req()).await.unwrap();
        let resp2 = est2.conn.serve(req()).await.unwrap();

        assert_eq!(conn_id(&resp1), 0);
        assert_eq!(
            conn_id(&resp2),
            1,
            "second request must not reuse a connection whose response body is still in flight"
        );
    }

    #[tokio::test]
    async fn pool_keeps_h1_connection_in_use_until_response_body_consumed() {
        let connector = build_test_connector(
            HttpPooledConnectorConfig {
                max_streams_per_connection: NonZeroUsize::new(1),
                max_connections_total: NonZeroUsize::new(4),
                ..Default::default()
            },
            tagging_mock_connector(),
        );

        let req = || create_test_request(Version::HTTP_11);

        let est1 = connector.serve(req()).await.unwrap();
        let resp1 = est1.conn.serve(req()).await.unwrap();
        drop(est1);

        let est2 = connector.serve(req()).await.unwrap();
        let resp2 = est2.conn.serve(req()).await.unwrap();

        assert_eq!(conn_id(&resp1), 0);
        assert_eq!(
            conn_id(&resp2),
            1,
            "h1: second request must not reuse a connection whose response body is still in flight"
        );
    }

    /// An h1 connection the server closed (`Connection: close`) must not be handed
    /// back out by the pool. Multiplex storage keeps the connection after a handout
    /// drops, so this relies on `ConnectionHealthWatcher` being marked broken and
    /// swept, the multiplex equivalent of the exclusive pool's `drop_connection_if_no_response`.
    #[tokio::test(start_paused = true)]
    async fn pool_does_not_reuse_h1_connection_after_server_close() {
        let conns = Arc::new(AtomicUsize::new(0));
        let inner =
            HttpConnectorLayer::default().into_layer(MockConnectorService::new(move || {
                let conn_id = conns.fetch_add(1, Ordering::Relaxed);
                HttpServer::auto(WeakScope::detached()).service(service_fn(
                    move |_req: Request| async move {
                        let mut resp = Response::new(Body::from("ok"));
                        let headers = resp.headers_mut();
                        headers.insert("x-conn-id", HeaderValue::from(conn_id as u64));
                        headers.insert("connection", HeaderValue::from_static("close"));
                        Ok::<_, Infallible>(resp)
                    },
                ))
            }));
        let connector = build_test_connector(
            HttpPooledConnectorConfig {
                max_connections_total: NonZeroUsize::new(4),
                ..Default::default()
            },
            inner,
        );

        let req = || create_test_request(Version::HTTP_11);

        // Serve and fully drain req1 so the h1 connection processes the close and
        // (should) get marked broken before it could be reused.
        let est1 = connector.serve(req()).await.unwrap();
        let resp1 = est1.conn.serve(req()).await.unwrap();
        drop(est1);
        let id1 = conn_id(&resp1);
        resp1.into_body().collect().await.unwrap();

        let est2 = connector.serve(req()).await.unwrap();
        let resp2 = est2.conn.serve(req()).await.unwrap();

        assert_eq!(id1, 0);
        assert_ne!(
            conn_id(&resp2),
            id1,
            "must not reuse an h1 connection the server closed"
        );
    }

    #[tokio::test]
    async fn pool_does_not_reuse_h1_connection_after_upgrade() {
        let conns = Arc::new(AtomicUsize::new(0));
        let inner =
            HttpConnectorLayer::default().into_layer(MockConnectorService::new(move || {
                let conn_id = conns.fetch_add(1, Ordering::Relaxed);
                HttpServer::auto(WeakScope::detached()).service(service_fn(
                    move |req: Request| async move {
                        let is_upgrade = req.uri().path().is_some_and(|path| path == "/upgrade");
                        if is_upgrade {
                            let on_upgrade = handle_upgrade(&req);
                            _ = tokio::spawn(async move {
                                _ = on_upgrade.await;
                            });
                        }

                        let mut resp = if is_upgrade {
                            Response::builder()
                                .status(StatusCode::SWITCHING_PROTOCOLS)
                                .header("connection", "upgrade")
                                .header("upgrade", "test")
                                .body(Body::empty())
                                .unwrap()
                        } else {
                            Response::new(Body::from("ok"))
                        };
                        resp.headers_mut()
                            .insert("x-conn-id", HeaderValue::from(conn_id as u64));
                        Ok::<_, Infallible>(resp)
                    },
                ))
            }));
        let connector = build_test_connector(HttpPooledConnectorConfig::default(), inner);

        let upgrade_request = Request::builder()
            .uri("https://www.example.com/upgrade")
            .version(Version::HTTP_11)
            .header("connection", "upgrade")
            .header("upgrade", "test")
            .body(Body::empty())
            .unwrap();
        let established = connector.serve(upgrade_request).await.unwrap();
        let response = established.conn.serve(established.input).await.unwrap();
        let first_conn_id = conn_id(&response);
        assert_eq!(
            established
                .conn
                .extensions()
                .get_ref::<ConnectionHealthWatcher>()
                .expect("pooled h1 connection health watcher")
                .health(),
            ConnectionHealth::Broken,
            "an h1 upgrade must be marked broken before returning its response"
        );
        let on_upgrade = handle_upgrade(&response);
        let body = response.into_body();
        drop(body);

        let request = create_test_request(Version::HTTP_11);
        let established = connector.serve(request).await.unwrap();
        let response = established.conn.serve(established.input).await.unwrap();
        assert_ne!(
            conn_id(&response),
            first_conn_id,
            "an upgraded h1 connection must be evicted before the next request"
        );
        drop(on_upgrade.await.unwrap());
    }

    /// An h1 response body abandoned before end-of-stream leaves the connection
    /// mid-message, the pool must not reuse it. Uses a body larger than the drain
    /// budget so it can neither be drained nor be fully buffered when dropped.
    #[tokio::test(start_paused = true)]
    async fn pool_does_not_reuse_h1_connection_after_body_dropped_early() {
        for drain in [None, Some(Http1BodyDrainConfig::default())] {
            h1_connection_not_reused_after_body_dropped_early(drain).await;
        }
    }

    async fn h1_connection_not_reused_after_body_dropped_early(
        drain: Option<Http1BodyDrainConfig>,
    ) {
        let conns = Arc::new(AtomicUsize::new(0));
        let inner =
            HttpConnectorLayer::default().into_layer(MockConnectorService::new(move || {
                let conn_id = conns.fetch_add(1, Ordering::Relaxed);
                HttpServer::auto(WeakScope::detached()).service(service_fn(
                    move |_req: Request| async move {
                        let mut resp = Response::new(Body::from(vec![0u8; kib(2048)]));
                        resp.headers_mut()
                            .insert("x-conn-id", HeaderValue::from(conn_id as u64));
                        Ok::<_, Infallible>(resp)
                    },
                ))
            }));
        let connector = build_test_connector(
            HttpPooledConnectorConfig {
                max_connections_total: NonZeroUsize::new(4),
                http1_body_drain: drain,
                ..Default::default()
            },
            inner,
        );

        let req = || create_test_request(Version::HTTP_11);

        // Take the response (headers) but drop it without reading the body.
        let est1 = connector.serve(req()).await.unwrap();
        let resp1 = est1.conn.serve(req()).await.unwrap();
        drop(est1);
        let id1 = conn_id(&resp1);
        drop(resp1);

        // Let the connection task observe the abandoned read and update health.
        sleep(Duration::from_millis(50)).await;

        let est2 = connector.serve(req()).await.unwrap();
        let resp2 = est2.conn.serve(req()).await.unwrap();

        assert_eq!(id1, 0);
        assert_ne!(
            conn_id(&resp2),
            id1,
            "must not reuse an h1 connection whose response body was abandoned mid-stream"
        );
    }

    /// Regression test: the h1 dispatcher also evicts a connection whose response
    /// body was abandoned, but it runs on the spawned connection task. An immediate
    /// follow-up request used to win that race and get handed the dead connection,
    /// failing with a closed-channel error. Eviction must be synchronous with
    /// abandoning the body: no sleeps/yields between the drop and the next request.
    /// A drained body keeps the connection checked out until its drain gives up.
    #[tokio::test]
    async fn pool_evicts_h1_connection_the_moment_its_streaming_body_is_abandoned() {
        for drain in [None, Some(Http1BodyDrainConfig::default())] {
            h1_streaming_body_abandoned_is_not_handed_out(drain).await;
        }
    }

    async fn h1_streaming_body_abandoned_is_not_handed_out(drain: Option<Http1BodyDrainConfig>) {
        let conns = Arc::new(AtomicUsize::new(0));
        let inner =
            HttpConnectorLayer::default().into_layer(MockConnectorService::new(move || {
                let conn_id = conns.fetch_add(1, Ordering::Relaxed);
                HttpServer::auto(WeakScope::detached()).service(service_fn(
                    move |_req: Request| async move {
                        // infinite SSE-like stream: never reaches end-of-stream
                        let stream = stream::repeat_with(|| {
                            Ok::<_, Infallible>(Bytes::from_static(b"data: ping\n\n"))
                        });
                        let mut resp = Response::new(Body::from_stream(stream));
                        resp.headers_mut()
                            .insert("x-conn-id", HeaderValue::from(conn_id as u64));
                        Ok::<_, Infallible>(resp)
                    },
                ))
            }));
        let connector = build_test_connector(
            HttpPooledConnectorConfig {
                max_connections_total: NonZeroUsize::new(4),
                http1_body_drain: drain,
                ..Default::default()
            },
            inner,
        );

        let req = || create_test_request(Version::HTTP_11);

        let est1 = connector.serve(req()).await.unwrap();
        let resp1 = est1.conn.serve(req()).await.unwrap();
        drop(est1);
        let id1 = conn_id(&resp1);

        // Read a few chunks mid-stream, then abandon the body.
        let mut body1 = resp1.into_body();
        for _ in 0..2 {
            body1.frame().await.unwrap().unwrap();
        }
        drop(body1);

        let est2 = connector.serve(req()).await.unwrap();
        let resp2 = est2.conn.serve(req()).await.unwrap();

        assert_eq!(id1, 0);
        assert_ne!(
            conn_id(&resp2),
            id1,
            "an h1 connection whose streaming body was just abandoned must not serve the next request"
        );
    }

    /// Dropping an in-flight h1 request future closes the shared connection: the
    /// connection must be evicted synchronously with the cancellation, before a
    /// follow-up request can check it out of the pool.
    #[tokio::test(start_paused = true)]
    async fn pool_evicts_h1_connection_when_inflight_request_cancelled() {
        let conns = Arc::new(AtomicUsize::new(0));
        let inner =
            HttpConnectorLayer::default().into_layer(MockConnectorService::new(move || {
                let conn_id = conns.fetch_add(1, Ordering::Relaxed);
                HttpServer::auto(WeakScope::detached()).service(service_fn(
                    move |_req: Request| async move {
                        sleep(Duration::from_secs(60)).await;
                        let mut resp = Response::new(Body::from("ok"));
                        resp.headers_mut()
                            .insert("x-conn-id", HeaderValue::from(conn_id as u64));
                        Ok::<_, Infallible>(resp)
                    },
                ))
            }));
        let connector = build_test_connector(
            HttpPooledConnectorConfig {
                max_connections_total: NonZeroUsize::new(4),
                ..Default::default()
            },
            inner,
        );

        let req = || create_test_request(Version::HTTP_11);

        let est1 = connector.serve(req()).await.unwrap();
        let send = est1.conn.serve(req());
        assert!(
            tokio::time::timeout(Duration::from_millis(10), send)
                .await
                .is_err(),
            "request should still be in flight when cancelled"
        );
        drop(est1);

        let est2 = connector.serve(req()).await.unwrap();
        let resp2 = est2.conn.serve(req()).await.unwrap();
        assert_eq!(
            conn_id(&resp2),
            1,
            "a cancelled in-flight h1 request must evict its connection; the next request dials fresh"
        );
    }

    fn mock_connect_proxy(
        dials: Arc<AtomicUsize>,
        tunnels: Arc<AtomicUsize>,
    ) -> impl Service<
        ConnectRequest,
        Output = EstablishedClientConnection<MockSocket, ConnectRequest>,
        Error = Infallible,
    > {
        MockConnectorService::new(move || {
            dials.fetch_add(1, Ordering::Relaxed);
            let tunnels = tunnels.clone();
            HttpServer::auto(WeakScope::detached()).service(service_fn(move |req: Request| {
                let tunnels = tunnels.clone();
                async move {
                    assert_eq!(req.method(), Method::CONNECT);
                    let on_upgrade = handle_upgrade(&req);
                    let tunnel_id = tunnels.fetch_add(1, Ordering::Relaxed);
                    _ = tokio::spawn(async move {
                        let tunnel = on_upgrade.await.unwrap();
                        let origin = HttpServer::auto(WeakScope::detached()).service(service_fn(
                            move |_req: Request| async move {
                                let mut resp = Response::new(Body::from("ok"));
                                resp.headers_mut()
                                    .insert("x-conn-id", HeaderValue::from(tunnel_id as u64));
                                Ok::<_, Infallible>(resp)
                            },
                        ));
                        _ = origin.serve(tunnel).await;
                    });
                    Ok::<_, Infallible>(Response::new(Body::empty()))
                }
            }))
        })
    }

    /// A connection tunneled through an HTTP CONNECT proxy must be reusable: the
    /// consumed h1 proxy hop is marked broken on upgrade, but the tunnel built on
    /// top forks that state instead of inheriting it. It used to inherit the
    /// broken mark (and the hop's MaxConcurrency of 1), evicting every proxied
    /// connection from the pool after a single request.
    #[tokio::test]
    async fn pool_reuses_connection_tunneled_through_connect_proxy() {
        let tunnels = Arc::new(AtomicUsize::new(0));
        let proxy = mock_connect_proxy(Arc::new(AtomicUsize::new(0)), tunnels.clone());
        let inner = HttpConnectorLayer::default().into_layer(
            HttpConnectProxyConnectorLayer::new()
                .into_layer(HttpConnectorLayer::default().into_layer(proxy)),
        );
        let connector = build_test_connector(
            HttpPooledConnectorConfig {
                max_connections_total: NonZeroUsize::new(4),
                ..Default::default()
            },
            inner,
        );

        let proxy_address = "http://alice:private-password@proxy.example:8080"
            .parse::<ProxyAddress>()
            .unwrap();
        let proxy = ProxyRoute::Proxy(proxy_address.clone());
        let req = || {
            let req = create_test_request(Version::HTTP_11);
            req.extensions().insert(proxy.clone());
            req.extensions().insert(PlaintextHttpProxyMode::Tunnel);
            req
        };

        let est1 = connector.serve(req()).await.unwrap();
        assert_eq!(
            est1.conn.extensions().get_ref::<EstablishedProxyRoute>(),
            Some(&EstablishedProxyRoute::Tunnel(proxy_address.clone())),
        );
        assert!(!est1.conn.extensions().contains::<ProxyRoute>());
        let resp1 = est1.conn.serve(req()).await.unwrap();
        assert_eq!(conn_id(&resp1), 0);
        // Drain to end-of-stream so the tunneled connection returns to the pool.
        resp1.into_body().collect().await.unwrap();

        let est2 = connector.serve(req()).await.unwrap();
        assert_eq!(
            est2.conn.extensions().get_ref::<EstablishedProxyRoute>(),
            Some(&EstablishedProxyRoute::Tunnel(proxy_address)),
        );
        assert!(!est2.conn.extensions().contains::<ProxyRoute>());
        let resp2 = est2.conn.serve(req()).await.unwrap();
        assert_eq!(
            conn_id(&resp2),
            0,
            "second request must reuse the CONNECT tunnel"
        );
        assert_eq!(
            tunnels.load(Ordering::Relaxed),
            1,
            "a reused tunnel means a single proxy dial"
        );
    }

    #[tokio::test]
    async fn two_tunnels_share_one_h2_proxy_connection() {
        tunnels_over_a_pooled_proxy(Version::HTTP_2, 1).await;
    }

    #[tokio::test]
    async fn each_tunnel_takes_an_h1_proxy_connection_of_its_own() {
        tunnels_over_a_pooled_proxy(Version::HTTP_11, 2).await;
    }

    async fn tunnels_over_a_pooled_proxy(proxy_version: Version, proxy_dials: usize) {
        let dials = Arc::new(AtomicUsize::new(0));
        let proxy = mock_connect_proxy(dials.clone(), Arc::new(AtomicUsize::new(0)));
        let to_proxy = HttpPooledConnectorConfig::default()
            .build_connector(HttpConnectorLayer::default().into_layer(proxy));
        let inner = HttpConnectorLayer::default()
            .into_layer(HttpConnectProxyConnectorLayer::new().into_layer(to_proxy));
        let connector = build_test_connector(HttpPooledConnectorConfig::default(), inner);

        let address = ProxyAddress {
            protocol: ProxyProtocol::Http {
                version: Some(proxy_version),
                secure: false,
                path_template: None,
            },
            ..ProxyAddress::try_from("http://proxy.example:8080").unwrap()
        };
        for origin in ["http://one.example", "http://two.example"] {
            let request = Request::builder()
                .uri(origin)
                .version(Version::HTTP_11)
                .body(Body::empty())
                .unwrap();
            request
                .extensions()
                .insert(ProxyRoute::Proxy(address.clone()));
            request.extensions().insert(PlaintextHttpProxyMode::Tunnel);
            let established = connector.serve(request).await.unwrap();
            let response = established
                .conn
                .serve(create_test_request(Version::HTTP_11))
                .await
                .unwrap();
            response.into_body().collect().await.unwrap();
        }

        assert_eq!(dials.load(Ordering::Relaxed), proxy_dials);
    }

    /// An h1 chunked response consumed through its terminal trailers frame is
    /// complete even though the body never reports `is_end_stream`: dropping it
    /// without polling the final `None` must not poison the connection, and the
    /// pool must reuse it.
    #[tokio::test]
    async fn pool_reuses_h1_connection_after_body_consumed_through_trailers() {
        let conns = Arc::new(AtomicUsize::new(0));
        let inner =
            HttpConnectorLayer::default().into_layer(MockConnectorService::new(move || {
                let conn_id = conns.fetch_add(1, Ordering::Relaxed);
                HttpServer::auto(WeakScope::detached()).service(service_fn(
                    move |_req: Request| async move {
                        let mut trailers = rama_http_types::HeaderMap::new();
                        trailers.insert("x-trailer", HeaderValue::from_static("yes"));
                        // unknown length -> chunked, so the trailers actually go on the wire
                        let stream =
                            stream::iter([Ok::<_, Infallible>(Bytes::from_static(b"hello"))]);
                        let body = Body::from_stream(stream)
                            .with_trailers(std::future::ready(Some(Ok(trailers))));
                        let mut resp = Response::new(Body::new(body));
                        let headers = resp.headers_mut();
                        headers.insert("x-conn-id", HeaderValue::from(conn_id as u64));
                        // the h1 encoder only sends trailer fields declared here
                        headers.insert("trailer", HeaderValue::from_static("x-trailer"));
                        Ok::<_, Infallible>(resp)
                    },
                ))
            }));
        let connector = build_test_connector(
            HttpPooledConnectorConfig {
                max_connections_total: NonZeroUsize::new(4),
                ..Default::default()
            },
            inner,
        );

        let req = || {
            let mut req = create_test_request(Version::HTTP_11);
            // the h1 server only encodes trailers when the request allows them
            req.headers_mut()
                .insert("te", HeaderValue::from_static("trailers"));
            req
        };

        let est1 = connector.serve(req()).await.unwrap();
        let resp1 = est1.conn.serve(req()).await.unwrap();
        let id1 = conn_id(&resp1);
        let mut body1 = resp1.into_body();
        let mut saw_trailers = false;
        while !saw_trailers {
            let frame = body1
                .frame()
                .await
                .expect("the response must yield frames up to its trailers")
                .unwrap();
            saw_trailers = frame.is_trailers();
        }
        // Consumed through the terminal trailers frame; drop before the final `None`.
        drop(body1);

        let est2 = connector.serve(req()).await.unwrap();
        let resp2 = est2.conn.serve(req()).await.unwrap();
        assert_eq!(id1, 0);
        assert_eq!(
            conn_id(&resp2),
            id1,
            "a connection whose response was consumed through trailers must be reused"
        );
    }

    #[tokio::test]
    async fn pool_reuses_connection_after_body_consumed() {
        let connector = build_test_connector(
            HttpPooledConnectorConfig {
                max_streams_per_connection: NonZeroUsize::new(1),
                max_connections_total: NonZeroUsize::new(4),
                ..Default::default()
            },
            tagging_mock_connector(),
        );

        let req = || create_test_request(Version::HTTP_2);

        let resp1 = connector
            .serve(req())
            .await
            .unwrap()
            .conn
            .serve(req())
            .await
            .unwrap();
        assert_eq!(conn_id(&resp1), 0);
        // Drain to end-of-stream: releases connection 0 back to the pool.
        resp1.into_body().collect().await.unwrap();

        let resp2 = connector
            .serve(req())
            .await
            .unwrap()
            .conn
            .serve(req())
            .await
            .unwrap();
        assert_eq!(
            conn_id(&resp2),
            0,
            "connection must be reused once its response body is consumed"
        );
    }

    #[tokio::test]
    async fn pool_multiplexes_on_h2() {
        let connector = build_test_connector(
            HttpPooledConnectorConfig::default(),
            tagging_mock_connector(),
        );

        let req = || create_test_request(Version::HTTP_2);

        // Hold resp1 (body unconsumed) so connection 0 stays in use.
        let resp1 = connector
            .serve(req())
            .await
            .unwrap()
            .conn
            .serve(req())
            .await
            .unwrap();
        let resp2 = connector
            .serve(req())
            .await
            .unwrap()
            .conn
            .serve(req())
            .await
            .unwrap();

        assert_eq!(conn_id(&resp1), 0);
        assert_eq!(
            conn_id(&resp2),
            0,
            "h2: a second in-flight request multiplexes onto the same connection"
        );
    }

    #[tokio::test]
    async fn pool_does_not_multiplex_on_h1() {
        let connector = build_test_connector(
            HttpPooledConnectorConfig::default(),
            tagging_mock_connector(),
        );

        let req = || create_test_request(Version::HTTP_11);

        let resp1 = connector
            .serve(req())
            .await
            .unwrap()
            .conn
            .serve(req())
            .await
            .unwrap();
        let resp2 = connector
            .serve(req())
            .await
            .unwrap()
            .conn
            .serve(req())
            .await
            .unwrap();

        assert_eq!(conn_id(&resp1), 0);
        assert_eq!(
            conn_id(&resp2),
            1,
            "h1 does not multiplex: a second in-flight request needs a new connection"
        );
    }

    #[tokio::test]
    async fn pool_respects_max_concurrent_streams() {
        let connector = build_test_connector(
            HttpPooledConnectorConfig {
                max_streams_per_connection: NonZeroUsize::new(2),
                max_connections_total: NonZeroUsize::new(4),
                ..Default::default()
            },
            tagging_mock_connector(),
        );

        let req = || create_test_request(Version::HTTP_2);

        // Three in-flight (bodies unconsumed) requests: two fit on connection 0.
        let resp1 = connector
            .serve(req())
            .await
            .unwrap()
            .conn
            .serve(req())
            .await
            .unwrap();
        let resp2 = connector
            .serve(req())
            .await
            .unwrap()
            .conn
            .serve(req())
            .await
            .unwrap();
        let resp3 = connector
            .serve(req())
            .await
            .unwrap()
            .conn
            .serve(req())
            .await
            .unwrap();

        assert_eq!(conn_id(&resp1), 0);
        assert_eq!(conn_id(&resp2), 0, "second request fits on connection 0");
        assert_eq!(
            conn_id(&resp3),
            1,
            "third request exceeds the per-connection limit, needs a new connection"
        );
    }

    /// Like [`tagging_mock_connector`] but each response carries a large body, so
    /// it genuinely streams over multiple frames rather than a single buffered one.
    fn large_body_mock_connector() -> impl ConnectorService<
        ConnectRequest,
        Connection: Service<Request, Output = Response, Error = BoxError> + ExtensionsRef,
    > {
        let conns = Arc::new(AtomicUsize::new(0));
        HttpConnectorLayer::default().into_layer(MockConnectorService::new(move || {
            let conn_id = conns.fetch_add(1, Ordering::Relaxed);
            HttpServer::auto(WeakScope::detached()).service(service_fn(
                move |_req: Request| async move {
                    let mut resp = Response::new(Body::from(vec![0u8; kib(1024)]));
                    resp.headers_mut()
                        .insert("x-conn-id", HeaderValue::from(conn_id as u64));
                    Ok::<_, Infallible>(resp)
                },
            ))
        }))
    }

    /// A connection stays bound for the whole of a *streaming* response body: it
    /// is not reusable while frames are still arriving, and is released precisely
    /// at end-of-stream (exercising `GuardedBody`'s `poll_frame -> Ready(None)`
    /// over real multi-frame h2 streaming).
    #[tokio::test]
    async fn pool_binds_connection_across_streaming_body() {
        let connector = build_test_connector(
            HttpPooledConnectorConfig {
                max_streams_per_connection: NonZeroUsize::new(1),
                max_connections_total: NonZeroUsize::new(4),
                ..Default::default()
            },
            large_body_mock_connector(),
        );

        let req = || create_test_request(Version::HTTP_2);

        // Read the headers and a single body frame: the stream is not yet at
        // end-of-stream, so connection 0 is still in use.
        let resp1 = connector
            .serve(req())
            .await
            .unwrap()
            .conn
            .serve(req())
            .await
            .unwrap();
        let id1 = conn_id(&resp1);
        let mut body1 = resp1.into_body();
        assert!(
            body1.frame().await.is_some(),
            "streaming body should yield at least one frame"
        );

        // Mid-stream: connection 0 must not be reused.
        let resp2 = connector
            .serve(req())
            .await
            .unwrap()
            .conn
            .serve(req())
            .await
            .unwrap();
        assert_eq!(id1, 0);
        assert_ne!(
            conn_id(&resp2),
            id1,
            "a connection still streaming its response body must not be reused"
        );

        // Drain body 1 to end-of-stream. `GuardedBody` releases the connection
        // right here (at `poll_frame -> Ready(None)`), not on drop.
        while let Some(frame) = body1.frame().await {
            frame.unwrap();
        }

        // `body1` is still in scope (not dropped), yet connection 0 is reused.
        // Proving the release happens at end-of-stream, not when the body drops.
        let resp3 = connector
            .serve(req())
            .await
            .unwrap()
            .conn
            .serve(req())
            .await
            .unwrap();
        assert_eq!(
            conn_id(&resp3),
            id1,
            "a connection is reused once its streaming body reaches end-of-stream"
        );
    }

    #[test]
    fn a_built_pool_takes_every_field_of_its_config() {
        let config = HttpPooledConnectorConfig {
            max_streams_per_connection: NonZeroUsize::new(3),
            max_connections_total: NonZeroUsize::new(5),
            max_connections_per_id: NonZeroUsize::new(4),
            max_idle_per_id: NonZeroUsize::new(2),
            max_idle_total: NonZeroUsize::new(6),
            saturation_policy: SaturationPolicy::EvictIdle,
            max_wait_before_dial: Some(Duration::from_millis(7)),
            max_connecting_per_id: NonZeroUsize::new(8),
            selection: MuxSelection::RoundRobin,
            idle_timeout: Some(Duration::from_secs(9)),
            wait_for_pool_timeout: Some(Duration::from_secs(10)),
            http1_body_drain: None,
        };
        let pool = format!("{:?}", config.build_pool::<(), u8>());
        for field in [
            "max_connections_total: Some(5)",
            "saturation: EvictIdle,",
            "max_connections_per_id: Some(4)",
            "per_id: Some(2)",
            "total: Some(6)",
            "idle_timeout: Some(9s)",
            "max_concurrent_streams: 3",
            "selection: RoundRobin",
            "streams_hint: true",
            "max_wait_before_dial: Some(7ms)",
            "max_connecting_per_id: Some(8)",
        ] {
            assert!(pool.contains(field), "{field} in {pool}");
        }
    }

    #[test]
    fn the_default_config_caps_nothing() {
        let config = HttpPooledConnectorConfig::default();
        assert_eq!(
            (
                config.max_streams_per_connection,
                config.max_connections_total,
                config.max_connections_per_id,
                config.max_idle_per_id,
                config.max_idle_total
            ),
            (None, None, None, None, None)
        );
        assert_eq!(config.saturation_policy, SaturationPolicy::default());
        assert_eq!(config.max_wait_before_dial, None);
        assert_eq!(config.max_connecting_per_id, None);
        assert_eq!(config.idle_timeout, Some(Duration::from_secs(90)));
        assert_eq!(config.wait_for_pool_timeout, Some(Duration::from_mins(2)));
        assert_eq!(
            config.http1_body_drain,
            Some(Http1BodyDrainConfig::default())
        );
    }

    #[cfg(feature = "quic")]
    #[tokio::test]
    async fn explicit_quic_profiles_partition_http_pool_connections_by_value() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let inner = service_fn({
            let attempts = attempts.clone();
            move |input: ConnectRequest| {
                attempts.fetch_add(1, Ordering::Relaxed);
                async move {
                    Ok::<_, ConnectionError>(EstablishedClientConnection {
                        input,
                        conn: ServiceInput::new(()),
                    })
                }
            }
        });
        let connector =
            PooledConnector::new(inner, MultiplexPool::new(), HttpConnIdentifier::new());
        for (kind, expected) in [(0, 1), (1, 2), (1, 2), (2, 3), (1, 3), (0, 3)] {
            let input = ConnectRequest::new("example.com:443".parse().unwrap())
                .with_application_protocol(Protocol::HTTPS);
            input
                .extensions()
                .insert(TargetHttpVersion(Version::HTTP_3));
            if kind != 0 {
                input
                    .extensions()
                    .insert(QuicProfile::standard().with_grease_quic_bit(kind == 1));
            }
            let _connection = connector.serve(input).await.unwrap();
            assert_eq!(attempts.load(Ordering::Relaxed), expected);
        }
    }
    #[tokio::test]
    async fn explicit_h3_settings_partition_http_pool_connections_by_value() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let inner = service_fn({
            let attempts = attempts.clone();
            move |input: ConnectRequest| {
                attempts.fetch_add(1, Ordering::Relaxed);
                async move {
                    Ok::<_, ConnectionError>(EstablishedClientConnection {
                        input,
                        conn: ServiceInput::new(()),
                    })
                }
            }
        });
        let connector =
            PooledConnector::new(inner, MultiplexPool::new(), HttpConnIdentifier::new());
        for (kind, expected) in [(0, 1), (1, 2), (1, 2), (2, 3), (1, 3), (0, 3)] {
            let input = ConnectRequest::new("example.com:443".parse().unwrap())
                .with_application_protocol(Protocol::HTTPS);
            input
                .extensions()
                .insert(TargetHttpVersion(Version::HTTP_3));
            if kind != 0 {
                let mut settings = Settings::new();
                settings.set(SettingId::FIRST_RESERVED, kind).unwrap();
                input
                    .extensions()
                    .insert(ClientSettingsProfile(Arc::new(settings)));
            }
            let _connection = connector.serve(input).await.unwrap();
            assert_eq!(attempts.load(Ordering::Relaxed), expected);
        }
    }

    #[tokio::test]
    async fn explicit_h3_startup_partitions_http_pool_connections_by_value() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let inner = service_fn({
            let attempts = attempts.clone();
            move |input: ConnectRequest| {
                attempts.fetch_add(1, Ordering::Relaxed);
                async move {
                    Ok::<_, ConnectionError>(EstablishedClientConnection {
                        input,
                        conn: ServiceInput::new(()),
                    })
                }
            }
        });
        let connector =
            PooledConnector::new(inner, MultiplexPool::new(), HttpConnIdentifier::new());
        let eager = CriticalStreamPreferences::default();
        let deferred = CriticalStreamPreferences {
            encoder: Startup::OnDemand,
            ..eager
        };
        for (preferences, expected) in [
            (None, 1),
            (Some(eager), 2),
            (Some(eager), 2),
            (Some(deferred), 3),
            (Some(eager), 3),
            (None, 3),
        ] {
            let input = ConnectRequest::new("example.com:443".parse().unwrap())
                .with_application_protocol(Protocol::HTTPS);
            input
                .extensions()
                .insert(TargetHttpVersion(Version::HTTP_3));
            if let Some(preferences) = preferences {
                input.extensions().insert(preferences);
            }
            let _connection = connector.serve(input).await.unwrap();
            assert_eq!(attempts.load(Ordering::Relaxed), expected);
        }
    }

    #[tokio::test]
    async fn explicit_h3_encoding_and_controls_partition_connections_by_value() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let inner = service_fn({
            let attempts = attempts.clone();
            move |input: ConnectRequest| {
                attempts.fetch_add(1, Ordering::Relaxed);
                async move {
                    Ok::<_, ConnectionError>(EstablishedClientConnection {
                        input,
                        conn: ServiceInput::new(()),
                    })
                }
            }
        });
        let connector =
            PooledConnector::new(inner, MultiplexPool::new(), HttpConnIdentifier::new());
        let deferred = EncoderPreferences {
            defer_dynamic_first_section: Some(true),
            ..EncoderPreferences::default()
        };
        let controls = |body| ClientControlPreferences {
            frames: vec![ClientControlFrame::Ignored {
                frame_type: FrameType::new(0x21),
                payload: Bytes::from_static(body),
            }]
            .into(),
        };
        for (encoding, control, expected) in [
            (None, None, 1),
            (Some(EncoderPreferences::default()), None, 2),
            (Some(deferred), None, 3),
            (Some(deferred), None, 3),
            (None, Some(controls(b"ab")), 4),
            (None, Some(controls(b"cd")), 5),
            (None, Some(controls(b"ab")), 5),
            (Some(deferred), Some(controls(b"ab")), 6),
            (Some(deferred), Some(controls(b"ab")), 6),
        ] {
            let input = ConnectRequest::new("example.com:443".parse().unwrap())
                .with_application_protocol(Protocol::HTTPS);
            input
                .extensions()
                .insert(TargetHttpVersion(Version::HTTP_3));
            if let Some(encoding) = encoding {
                input.extensions().insert(encoding);
            }
            if let Some(control) = control {
                input.extensions().insert(control);
            }
            let _connection = connector.serve(input).await.unwrap();
            assert_eq!(attempts.load(Ordering::Relaxed), expected);
        }
    }
}
