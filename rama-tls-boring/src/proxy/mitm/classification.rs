use rama_utils::str::any_submatch_ignore_ascii_case;

use super::HandshakeRelayClassification;

const PEER_TRUST_ALERTS: [(u8, &str); 4] = [
    (44, "certificate_revoked"),
    (45, "certificate_expired"),
    (46, "certificate_unknown"),
    (48, "unknown_ca"),
];

const LOCAL_TRUST_REASONS: &[&str] = &[
    "certificate_verify_failed",
    "no_matching_issuer",
    "untrusted",
];

impl HandshakeRelayClassification {
    /// Classify a TLS alert description carried by a handshake failure.
    ///
    /// Callers must also establish the alert's provenance before using it for policy.
    #[inline(always)]
    pub fn from_tls_alert(alert: u8) -> Self {
        if PEER_TRUST_ALERTS.iter().any(|&(code, _)| code == alert) {
            Self::CertTrust
        } else {
            Self::TlsProtocol
        }
    }

    /// Classify the native reason strings from a BoringSSL handshake error stack.
    #[inline(always)]
    pub fn from_boring_reasons<'a>(reasons: impl IntoIterator<Item = &'a str>) -> Self {
        if reasons.into_iter().any(reason_is_cert_trust_signal) {
            Self::CertTrust
        } else {
            Self::TlsProtocol
        }
    }
}

#[inline(always)]
pub(super) fn reason_is_cert_trust_signal(reason: &str) -> bool {
    any_submatch_ignore_ascii_case(reason, LOCAL_TRUST_REASONS)
        || PEER_TRUST_ALERTS
            .iter()
            .any(|(_, name)| any_submatch_ignore_ascii_case(reason, &[*name]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_and_quic_trust_alerts_agree() {
        for alert in 0..=u8::MAX {
            let from_wire = HandshakeRelayClassification::from_tls_alert(alert);
            assert_eq!(
                from_wire == HandshakeRelayClassification::CertTrust,
                matches!(alert, 44 | 45 | 46 | 48)
            );
            if let Some((_, name)) = PEER_TRUST_ALERTS.iter().find(|&&(code, _)| code == alert) {
                let reason = format!("TLSV1_ALERT_{}", name.to_ascii_uppercase());
                assert_eq!(
                    from_wire,
                    HandshakeRelayClassification::from_boring_reasons([reason.as_str()])
                );
            }
        }
    }
}
