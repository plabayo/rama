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
                    let kind = match (protected_peer_close, identity_installed, client_auth, alert)
                    {
                        (true, true, true, 42..=46 | 48 | 49 | 116) => ClientAuth,
                        (true, true, false, 44..=46 | 48) => Handshake {
                            direction: Ingress,
                            classification: CertTrust,
                        },
                        _ => Handshake {
                            direction: Ingress,
                            classification: TlsProtocol,
                        },
                    };
                    assert_eq!(error.kind(), kind, "ingress alert {alert}");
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

#[test]
fn origin_credential_alert_requires_a_credential_request() {
    let errors = RelayErrors::new(None, None);
    for (code, credential_requested, kind) in [
        (TransportErrorCode::crypto(116), true, ClientAuth),
        (
            TransportErrorCode::crypto(116),
            false,
            Handshake {
                direction: Egress,
                classification: TlsProtocol,
            },
        ),
        (
            TransportErrorCode::crypto(120),
            true,
            Handshake {
                direction: Egress,
                classification: TlsProtocol,
            },
        ),
        (
            TransportErrorCode::NO_ERROR,
            true,
            Handshake {
                direction: Egress,
                classification: Transport,
            },
        ),
    ] {
        let error = errors.connection(
            HandshakePhase::Egress {
                credential_requested,
            },
            ConnectionError::ConnectionClosed(ConnectionClose {
                error_code: code,
                frame_type: None,
                reason: Default::default(),
            })
            .into(),
        );
        assert_eq!(error.kind(), kind, "origin close {code:?}");
    }
}
