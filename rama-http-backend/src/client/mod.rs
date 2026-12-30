//! Rama HTTP client module,

mod svc;
#[doc(inline)]
pub use svc::HttpClientService;
pub(crate) use svc::SendAttempts;
#[cfg(feature = "quic")]
pub(crate) use svc::{classify_http3_error, note_http3_unprocessed};

mod connect_request;
#[doc(inline)]
pub use connect_request::{HttpConnectRequestAdapter, HttpConnectRequestAdapterLayer};

mod conn;
#[cfg(feature = "quic")]
#[doc(inline)]
pub use conn::Http3Leg;
#[doc(inline)]
pub use conn::{
    H2MaxQueuedInformationalBytes, HttpConnector, HttpConnectorLayer, HttpConnectorTransport,
    MaxInformationalResponses, NoHttp3Leg, RefusedStreamBudget, http_connect,
    http2_eager_handshake,
};
pub(crate) use conn::{ResponseLimits, http_connect_with, requires_h2_confirmation};

mod bind_body;
#[doc(inline)]
pub use bind_body::{BindBodyToConn, BindBodyToConnLayer, BindBodyToConnector};

mod drain;
#[doc(inline)]
pub use drain::Http1BodyDrainConfig;

mod h2_preferences;

mod pool;
#[doc(inline)]
pub use pool::{HttpConnId, HttpConnIdentifier, HttpPooledConnector, HttpPooledConnectorConfig};

pub mod proxy;

#[cfg(feature = "quic")]
#[cfg_attr(docsrs, doc(cfg(feature = "quic")))]
pub mod h3;
#[cfg(feature = "quic")]
#[doc(inline)]
pub use h3::{Http3Connector, Http3ConnectorBuilder};

mod transport;
#[cfg(feature = "quic")]
#[doc(inline)]
pub use transport::{Http3Transport, HttpTransportConnector};
#[doc(inline)]
pub use transport::{HttpTransport, IntoHttpTransport};
