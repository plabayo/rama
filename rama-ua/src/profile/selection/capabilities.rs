//! Required protocol components for one transport and advertised ALPN set.

use rama_net::tls::{ApplicationProtocol, TlsAlpn};
use serde::{Deserialize, Serialize};

use crate::profile::{model::identity::Transport, selection::variants::SelectionError};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
/// Protocol components a selected profile must provide together.
pub struct CapabilitySet {
    pub h1: bool,
    pub h2: bool,
    pub h3: bool,
    pub tls_tcp: bool,
    pub tls_quic: bool,
    pub quic: bool,
}

impl CapabilitySet {
    /// Capabilities of a connection on `transport` offering `alpn`.
    pub fn for_alpn(alpn: &TlsAlpn, transport: Transport) -> Result<Self, SelectionError> {
        let mut required = Self::default();
        for protocol in &alpn.0 {
            match protocol {
                ApplicationProtocol::HTTP_09
                | ApplicationProtocol::HTTP_10
                | ApplicationProtocol::HTTP_11 => required.h1 = true,
                ApplicationProtocol::HTTP_2 | ApplicationProtocol::HTTP_2_TCP => {
                    required.h2 = true;
                }
                ApplicationProtocol::HTTP_3 => required.h3 = true,
                other => {
                    return Err(SelectionError::UnsupportedAlpn(
                        other.as_bytes().to_vec().into(),
                    ));
                }
            }
        }
        if !required.h1 && !required.h2 && !required.h3 {
            return Err(SelectionError::MissingHttpAlpn);
        }
        let quic = matches!(transport, Transport::QuicTls | Transport::Quic);
        if quic != required.h3 || (quic && (required.h1 || required.h2)) {
            return Err(SelectionError::IncompatibleTransport);
        }
        required.tls_tcp = transport == Transport::TlsTcp;
        required.tls_quic = transport == Transport::QuicTls;
        required.quic = quic;
        Ok(required)
    }

    /// The transport of a connection that provides these capabilities; the inverse of
    /// [`Self::for_alpn`].
    pub(crate) fn transport(self) -> Transport {
        if self.tls_quic {
            Transport::QuicTls
        } else if self.quic {
            Transport::Quic
        } else if self.tls_tcp {
            Transport::TlsTcp
        } else {
            Transport::Tcp
        }
    }

    /// Whether the connection is secured by TLS; every other one is cleartext.
    pub(crate) fn is_secure(self) -> bool {
        matches!(self.transport(), Transport::TlsTcp | Transport::QuicTls)
    }

    pub(super) fn supports(self, required: Self) -> bool {
        (!required.h1 || self.h1)
            && (!required.h2 || self.h2)
            && (!required.h3 || self.h3)
            && (!required.tls_tcp || self.tls_tcp)
            && (!required.tls_quic || self.tls_quic)
            && (!required.quic || self.quic)
    }

    pub(super) fn bytes(self) -> [u8; 6] {
        [
            self.h1 as u8,
            self.h2 as u8,
            self.h3 as u8,
            self.tls_tcp as u8,
            self.tls_quic as u8,
            self.quic as u8,
        ]
    }
}

impl From<crate::profile::selection::database::ProfileCapabilities> for CapabilitySet {
    fn from(value: crate::profile::selection::database::ProfileCapabilities) -> Self {
        Self {
            h1: value.h1,
            h2: value.h2,
            h3: value.h3,
            tls_tcp: value.tls_tcp,
            tls_quic: value.tls_quic,
            quic: value.quic,
        }
    }
}
