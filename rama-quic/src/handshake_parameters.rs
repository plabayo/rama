use rama_core::extensions::Extension;
use rama_quic_proto::transport_parameters::TransportParameters;
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
/// Semantic transport limits advertised by one endpoint, including protocol defaults.
/// Local and remote stream directions are relative to the endpoint advertising these parameters.
pub struct QuicTransportLimits {
    /// Whether the advertising endpoint prohibits peer-initiated active migration.
    pub disable_active_migration: bool,

    /// Advertised maximum idle timeout, in milliseconds; zero disables this timeout.
    pub max_idle_timeout: u64,

    /// Largest UDP payload the advertising endpoint accepts, in bytes.
    pub max_udp_payload_size: u64,

    /// Maximum peer-issued connection IDs the advertising endpoint retains.
    pub active_connection_id_limit: u64,

    /// Initial connection-wide receive credit, in bytes.
    pub initial_max_data: u64,

    /// Initial receive credit for locally initiated bidirectional streams, in bytes.
    pub initial_max_stream_data_bidi_local: u64,

    /// Initial receive credit for remotely initiated bidirectional streams, in bytes.
    pub initial_max_stream_data_bidi_remote: u64,

    /// Initial receive credit per remotely initiated unidirectional stream, in bytes.
    pub initial_max_stream_data_uni: u64,

    /// Initial number of bidirectional streams the peer may open.
    pub initial_max_streams_bidi: u64,

    /// Initial number of unidirectional streams the peer may open.
    pub initial_max_streams_uni: u64,

    /// Largest accepted DATAGRAM frame, including its header, in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_datagram_frame_size: Option<u64>,

    /// Whether the endpoint accepts a cleared QUIC fixed bit.
    pub grease_quic_bit: bool,
}

impl From<&TransportParameters> for QuicTransportLimits {
    fn from(params: &TransportParameters) -> Self {
        Self {
            disable_active_migration: params.disable_active_migration,
            max_idle_timeout: params.max_idle_timeout.into_inner(),
            max_udp_payload_size: params.max_udp_payload_size.into_inner(),
            active_connection_id_limit: params.active_connection_id_limit.into_inner(),
            initial_max_data: params.initial_max_data.into_inner(),
            initial_max_stream_data_bidi_local: params
                .initial_max_stream_data_bidi_local
                .into_inner(),
            initial_max_stream_data_bidi_remote: params
                .initial_max_stream_data_bidi_remote
                .into_inner(),
            initial_max_stream_data_uni: params.initial_max_stream_data_uni.into_inner(),
            initial_max_streams_bidi: params.initial_max_streams_bidi.into_inner(),
            initial_max_streams_uni: params.initial_max_streams_uni.into_inner(),
            max_datagram_frame_size: params
                .max_datagram_frame_size
                .map(|value| value.into_inner()),
            grease_quic_bit: params.grease_quic_bit,
        }
    }
}

/// Transport limits on one established connection, relative to the endpoint reading them.
/// Published once, after receiving the peer's parameters for the current handshake, when
/// [`TransportConfig::set_observe_handshake_parameters`](crate::TransportConfig::set_observe_handshake_parameters)
/// is enabled. No connection IDs, reset tokens or addresses are retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Extension)]
#[extension(tags(net), scope(connection))]
pub struct QuicHandshakeParameters {
    pub local: QuicTransportLimits,
    pub peer: QuicTransportLimits,
    /// Negotiated idle timeout in milliseconds. None when both endpoints disable it.
    pub effective_idle_timeout_ms: Option<u64>,
}
