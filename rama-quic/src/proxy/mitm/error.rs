use std::{error::Error, fmt};

use rama_core::{
    error::{BoxError, CauseExt as _},
    telemetry::tracing,
};
use rama_crypto::dep::boring::ssl::quic::QuicError;
use rama_net::{client::ConnectorTarget, tls::ServerName};
use rama_tls_boring::proxy::{
    HandshakeRelayClassification::{self, CertTrust, TlsProtocol, Transport, Unclassified},
    TlsMitmRelayError,
    TlsMitmRelayErrorDirection::{self, Egress, Ingress},
    TlsMitmRelayErrorKind::{self, ClientAuth, Handshake, Timeout},
};

use crate::{
    ConnectionError,
    driver::{HandshakeDriverStopped, HandshakeFailure},
};

#[derive(Clone, Copy)]
pub(super) enum HandshakePhase {
    IngressSetup,
    Ingress { client_auth: bool },
    Egress { credential_requested: bool },
}

#[derive(Clone, Copy)]
pub(super) struct RelayErrors<'a> {
    target: Option<&'a ConnectorTarget>,
    sni: Option<&'a ServerName>,
}

impl<'a> RelayErrors<'a> {
    pub(super) fn new(target: Option<&'a ConnectorTarget>, sni: Option<&'a ServerName>) -> Self {
        Self { target, sni }
    }

    pub(super) fn make(
        self,
        kind: TlsMitmRelayErrorKind,
        source: impl Into<BoxError>,
    ) -> TlsMitmRelayError {
        TlsMitmRelayError::new(
            kind,
            source,
            self.target.map(|target| target.0.clone()),
            self.sni.cloned(),
        )
    }

    pub(super) fn tls_protocol(
        self,
        direction: TlsMitmRelayErrorDirection,
        source: impl Into<BoxError>,
    ) -> TlsMitmRelayError {
        self.make(
            Handshake {
                direction,
                classification: TlsProtocol,
            },
            source,
        )
    }

    pub(super) fn connection(
        self,
        phase: HandshakePhase,
        failure: HandshakeFailure,
    ) -> TlsMitmRelayError {
        let (direction, identity_installed, client_auth) = match phase {
            HandshakePhase::IngressSetup => (Ingress, false, false),
            HandshakePhase::Ingress { client_auth } => (Ingress, true, client_auth),
            HandshakePhase::Egress {
                credential_requested,
            } => (Egress, false, credential_requested),
        };
        let HandshakeFailure {
            mut error,
            protected_peer_close,
        } = failure;
        if direction == Egress {
            log_origin_handshake(&error);
        }
        let kind = match &mut error {
            ConnectionError::TimedOut => Timeout,
            ConnectionError::ConnectionClosed(close) => {
                let alert = tls_alert(u64::from(close.error_code));
                close.reason = Default::default();
                let classification =
                    alert.map_or(Transport, HandshakeRelayClassification::from_tls_alert);
                let is_trust = classification == CertTrust;
                match direction {
                    Ingress
                        if identity_installed
                            && protected_peer_close
                            && client_auth
                            && (is_trust || alert.is_some_and(credential_alert)) =>
                    {
                        ClientAuth
                    }
                    Ingress if is_trust && !(identity_installed && protected_peer_close) => {
                        Handshake {
                            direction,
                            classification: TlsProtocol,
                        }
                    }
                    Egress if client_auth && alert.is_some_and(credential_alert) => ClientAuth,
                    _ => Handshake {
                        direction,
                        classification,
                    },
                }
            }
            ConnectionError::TransportError(error) => {
                let native = error.find_cause::<QuicError>();
                let stack = match native {
                    Some(QuicError::Tls(error)) => error.ssl_error(),
                    _ => None,
                };
                let classification = stack.map(|stack| {
                    HandshakeRelayClassification::from_boring_reasons(
                        stack.errors().iter().filter_map(|reason| reason.reason()),
                    )
                });
                let cert_callback = stack.is_some_and(|stack| {
                    stack.errors().iter().any(|reason| {
                        reason
                            .reason()
                            .is_some_and(|reason| reason.eq_ignore_ascii_case("cert_cb_error"))
                    })
                });
                let alert = tls_alert(u64::from(error.code));
                let marked_client_auth = error.has_cause::<ClientAuthFailure>();
                if marked_client_auth
                    || (direction == Egress && cert_callback)
                    || (direction == Ingress
                        && client_auth
                        && (classification == Some(CertTrust)
                            || alert.is_some_and(credential_alert)))
                {
                    ClientAuth
                } else {
                    let classification = match (direction, classification, native, alert) {
                        (Ingress, Some(CertTrust), _, _) => TlsProtocol,
                        (_, Some(classification), _, _) => classification,
                        (_, _, Some(QuicError::Tls(_)), _) | (_, _, _, Some(_)) => TlsProtocol,
                        (_, _, Some(_), _) => Unclassified,
                        (_, _, _, _) if error.has_cause::<HandshakeDriverStopped>() => Unclassified,
                        _ => Transport,
                    };
                    Handshake {
                        direction,
                        classification,
                    }
                }
            }
            ConnectionError::ApplicationClosed(close) => {
                close.reason = Default::default();
                Handshake {
                    direction,
                    classification: Transport,
                }
            }
            _ => Handshake {
                direction,
                classification: Transport,
            },
        };
        self.make(kind, error)
    }
}

fn tls_alert(code: u64) -> Option<u8> {
    code.checked_sub(0x100)
        .and_then(|alert| u8::try_from(alert).ok())
}

fn credential_alert(alert: u8) -> bool {
    matches!(alert, 42..=46 | 48 | 49 | 116)
}

#[derive(Debug)]
pub(super) struct ClientAuthFailure(pub(super) BoxError);

impl fmt::Display for ClientAuthFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QUIC MITM client authentication setup failed")
    }
}

impl Error for ClientAuthFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

/// Apple keeps structured fields private; expose only a static refusal class.
pub(super) fn origin_refusal(class: &'static str, error: impl Into<BoxError>) -> BoxError {
    tracing::warn!("QUIC MITM origin refused: {class}");
    error.into()
}

/// Only protocol-defined codes and static kinds are public.
fn log_origin_handshake(error: &ConnectionError) {
    let (kind, code) = match error {
        ConnectionError::VersionMismatch { .. } => ("version-mismatch", None),
        ConnectionError::TransportError(error) => ("transport", Some(u64::from(error.code))),
        ConnectionError::ConnectionClosed(error) => {
            ("peer-transport", Some(u64::from(error.error_code)))
        }
        ConnectionError::ApplicationClosed(_) => ("application-closed", None),
        ConnectionError::Reset => ("reset", None),
        ConnectionError::TimedOut => ("timed-out", None),
        ConnectionError::LocallyClosed => ("locally-closed", None),
        ConnectionError::CidsExhausted => ("cids-exhausted", None),
        ConnectionError::EndpointInUse => ("endpoint-in-use", None),
    };
    match code {
        Some(code) if tls_alert(code).is_some() => {
            tracing::warn!("QUIC MITM origin refused: origin-handshake:{kind}-crypto-0x{code:x}");
        }
        Some(code) => {
            tracing::warn!("QUIC MITM origin refused: origin-handshake:{kind}-0x{code:x}");
        }
        None => {
            tracing::warn!("QUIC MITM origin refused: origin-handshake:{kind}");
        }
    }
}

#[cfg(test)]
mod tests {
    use rama_quic_proto::{TransportError, TransportErrorCode, frame::ConnectionClose};

    use super::*;

    #[test]
    fn handshake_driver_shutdown_uses_the_local_cause() {
        let errors = RelayErrors::new(None, None);
        let transport =
            TransportError::INTERNAL_ERROR("QUIC handshake driver stopped without a result");
        for (error, classification) in [
            (transport.clone(), Transport),
            (transport.with_cause(HandshakeDriverStopped), Unclassified),
        ] {
            let relay = errors.connection(
                HandshakePhase::IngressSetup,
                ConnectionError::from(error).into(),
            );
            assert_eq!(
                relay.kind(),
                Handshake {
                    direction: Ingress,
                    classification
                }
            );
        }
    }

    #[test]
    fn ingress_trust_requires_protected_close_and_installed_identity() {
        let errors = RelayErrors::new(None, None);
        for alert in 0..=u8::MAX {
            let code = TransportErrorCode::crypto(alert);
            for protected_peer_close in [false, true] {
                for identity_installed in [false, true] {
                    for client_auth in [false, true] {
                        let phase = if identity_installed {
                            HandshakePhase::Ingress { client_auth }
                        } else {
                            HandshakePhase::IngressSetup
                        };
                        let error = errors.connection(
                            phase,
                            HandshakeFailure {
                                error: ConnectionError::ConnectionClosed(ConnectionClose {
                                    error_code: code,
                                    frame_type: None,
                                    reason: b"peer-controlled diagnostics".as_slice().into(),
                                }),
                                protected_peer_close,
                            },
                        );
                        let bypassable = matches!(
                            error.kind(),
                            Handshake {
                                classification: CertTrust,
                                ..
                            }
                        );
                        assert_eq!(
                            bypassable,
                            protected_peer_close
                                && identity_installed
                                && !client_auth
                                && matches!(alert, 44 | 45 | 46 | 48)
                        );
                        assert!(!error.to_string().contains("peer-controlled"));
                        let Some(ConnectionError::ConnectionClosed(close)) =
                            error.find_cause::<ConnectionError>()
                        else {
                            panic!("missing typed close: {error}");
                        };
                        assert_eq!(close.error_code, code);
                    }
                }
            }
        }
        let error = errors.connection(
            HandshakePhase::Ingress { client_auth: false },
            ConnectionError::from(TransportError::new(TransportErrorCode::crypto(48), "")).into(),
        );
        assert_eq!(
            error.kind(),
            Handshake {
                direction: Ingress,
                classification: TlsProtocol
            }
        );
    }
}
