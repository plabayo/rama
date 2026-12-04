//! Negotiated TLS values displayed by the fingerprint and echo services.

use crate::{
    extensions::Extensions,
    tls::{KeyExchangeKind, SupportedGroup, client::NegotiatedTlsParameters},
};
use serde::Serialize;

/// A server's view of the negotiated parameters on the inbound connection.
/// TLS identifiers include their wire values, including unrecognized groups.
/// Optional fields serialize as null when unused or unreported by the TLS backend.
#[derive(Debug, Serialize)]
pub struct NegotiatedTlsInfo {
    pub protocol_version: String,
    pub alpn: Option<String>,
    pub cipher_suite: Option<String>,
    pub key_exchange_group: Option<String>,
    pub key_exchange_kind: Option<KeyExchangeKind>,
    pub resumed: Option<bool>,
    pub certificate_compression: Option<String>,
    pub client_signature_scheme: Option<String>,
}

impl NegotiatedTlsInfo {
    /// Read negotiated values even when the ClientHello was not captured.
    #[must_use]
    pub fn from_extensions(ext: &Extensions) -> Option<Self> {
        let params = ext.get_ref::<NegotiatedTlsParameters>()?;
        let algorithms = params.algorithms;
        Some(Self {
            protocol_version: params.protocol_version.to_string(),
            alpn: params
                .application_layer_protocol
                .as_ref()
                .map(ToString::to_string),
            cipher_suite: algorithms.cipher_suite.map(|suite| suite.to_string()),
            key_exchange_group: algorithms.key_exchange_group.map(|group| group.to_string()),
            key_exchange_kind: algorithms
                .key_exchange_group
                .map(SupportedGroup::key_exchange_kind),
            resumed: params.resumed,
            certificate_compression: algorithms
                .certificate_compression
                .map(|algorithm| algorithm.to_string()),
            client_signature_scheme: algorithms
                .peer_signature_scheme
                .map(|scheme| scheme.to_string()),
        })
    }
}
