//! generic client net logic

mod observation;
pub use observation::{AttemptEvent, observe_attempt};

mod attempt;
#[doc(inline)]
pub use attempt::{ConnectionAttempt, ConnectionAttemptTransfer, ConnectionPolicyScope};

mod conn;
#[doc(inline)]
pub use conn::{BoxedConnectorService, ConnectorService, EstablishedClientConnection};

mod map_established_connection;
#[doc(inline)]
pub use map_established_connection::{MapEstablishedConnection, MapEstablishedConnectionLayer};

mod error;
#[doc(inline)]
pub use error::{ConnectionError, ConnectionErrorDomain, ConnectionErrorKind};

#[doc(inline)]
pub use crate::address::ConnectorTarget;

mod connector;
#[doc(inline)]
pub use connector::{
    AddressCandidates, ConnectorTargetStream, ConnectorTransportProtocol, EndpointCandidates,
    NoConnectionCandidates, UnresolvedTarget, race_connect,
};

mod abortable;
#[doc(inline)]
pub use abortable::AbortableConnectorService;

pub mod pool;

mod either_conn;
#[doc(inline)]
pub use either_conn::{
    EitherConn, EitherConn3, EitherConn3Connected, EitherConn4, EitherConn4Connected, EitherConn5,
    EitherConn5Connected, EitherConn6, EitherConn6Connected, EitherConn7, EitherConn7Connected,
    EitherConn8, EitherConn8Connected, EitherConn9, EitherConn9Connected, EitherConnConnected,
};

mod connect_request;
#[doc(inline)]
pub use connect_request::ConnectRequest;

mod proxy;
#[doc(inline)]
pub use proxy::{
    BypassRules, DEFAULT_SYSTEM_PROXY_CONFIG_TTL, DialedProxyConnection, DirectOnlyConnector,
    DirectOnlyConnectorLayer, EstablishedProxyRoute, LazyProxyAddressLayer,
    LazyProxyAddressService, MaybeProxied, MaybeProxiedConnector, NoProxyEnvLayer,
    NoProxyEnvService, PlaintextProxyOnly, PlaintextProxyOnlyLayer, ProxiedRoute,
    ProxyAddressLayer, ProxyAddressService, ProxyBypassLayer, ProxyBypassService,
    ProxyConnectionExtensions, ProxyConnectionExtensionsTransfer, ProxyDialRequest, ProxyDialer,
    ProxyDialerLayer, ProxyEnvLayer, ProxyEnvService, ProxyRoute, ProxyRouteConnectError,
    ProxyRouteContext, ProxyRouteFailureCache, ProxyRouteFailureCacheConfig,
    ProxyRouteFailureCacheConnector, ProxyRouteFailureCacheLayer, ProxyRouteFailureCacheScope,
    ProxyRouteFailureCachedError, ProxyRouteIndex, ProxyRoutes, ProxyRoutesConnector,
    ProxyRoutesConnectorLayer, ProxyRoutesLayer, ProxyRoutesService, ProxySelector,
    SystemProxyConfig, SystemProxyConnectLayer, SystemProxyConnectService,
    SystemProxyInvalidBypassRulePolicy, SystemProxyLayer, SystemProxyPacDisabled,
    SystemProxyPacDisabledResolver, SystemProxyPacRequest, SystemProxyPacResolver,
    SystemProxyPacService, SystemProxyService, proxy_connection_reuse, proxy_request,
    proxy_request_uri,
};
