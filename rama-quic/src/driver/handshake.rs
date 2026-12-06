use std::{error::Error, fmt};

use crate::ConnectionError;

/// A QUIC handshake failure with the packet protection of a peer transport close.
#[derive(Debug)]
pub struct HandshakeFailure {
    pub(crate) error: ConnectionError,
    pub(crate) protected_peer_close: bool,
}

impl HandshakeFailure {
    /// The error that ended establishment.
    #[must_use]
    #[inline(always)]
    pub fn connection_error(&self) -> &ConnectionError {
        &self.error
    }

    /// The error that ended establishment.
    #[must_use]
    #[inline(always)]
    pub fn into_connection_error(self) -> ConnectionError {
        self.error
    }

    /// Whether a peer transport close was received under Handshake or 1-RTT keys.
    ///
    /// Initial and 0-RTT closes, local failures, and errors without packet provenance
    /// return `false`.
    #[must_use]
    #[inline(always)]
    pub fn is_protected_peer_close(&self) -> bool {
        self.protected_peer_close
    }
}

impl From<ConnectionError> for HandshakeFailure {
    #[inline(always)]
    fn from(error: ConnectionError) -> Self {
        Self {
            error,
            protected_peer_close: false,
        }
    }
}

impl fmt::Display for HandshakeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl Error for HandshakeFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}

#[derive(Debug)]
pub(crate) struct HandshakeDriverStopped;

impl HandshakeDriverStopped {
    const REASON: &str = "QUIC handshake driver stopped without a result";

    pub(super) fn connection_error() -> ConnectionError {
        rama_quic_proto::TransportError::INTERNAL_ERROR(Self::REASON)
            .with_cause(Self)
            .into()
    }
}

impl fmt::Display for HandshakeDriverStopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(Self::REASON)
    }
}

impl Error for HandshakeDriverStopped {}
