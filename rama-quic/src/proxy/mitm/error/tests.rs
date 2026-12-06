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
