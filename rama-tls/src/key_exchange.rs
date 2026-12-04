//! TLS key exchange groups and their TLS 1.3 key-share encodings.

use crate::SupportedGroup;

/// Family of a TLS named group's key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyExchangeKind {
    Classical,
    HybridPostQuantum,
    PostQuantum,
    Unknown,
}

impl std::fmt::Display for KeyExchangeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Classical => "Classical",
            Self::HybridPostQuantum => "Hybrid post-quantum",
            Self::PostQuantum => "Post-quantum",
            Self::Unknown => "Unknown",
        })
    }
}

impl SupportedGroup {
    /// Classify the key exchange independently of the cipher suite and authentication.
    #[must_use]
    pub const fn key_exchange_kind(self) -> KeyExchangeKind {
        match self {
            Self::MLKEM512 | Self::MLKEM768 | Self::MLKEM1024 => KeyExchangeKind::PostQuantum,
            Self::SECP256R1MLKEM768
            | Self::X25519MLKEM768
            | Self::SECP384R1MLKEM1024
            | Self::X25519KYBER768DRAFT00
            | Self::X25519KYBER512DRAFT00
            | Self::X25519KYBER768DRAFT00OLD
            | Self::P256R1KYBER768DRAFT00
            | Self::SECP256R1KYBER768DRAFT00 => KeyExchangeKind::HybridPostQuantum,
            Self::Unknown(_) => KeyExchangeKind::Unknown,
            Self::SECT163K1
            | Self::SECT163R1
            | Self::SECT163R2
            | Self::SECT193R1
            | Self::SECT193R2
            | Self::SECT233K1
            | Self::SECT233R1
            | Self::SECT239K1
            | Self::SECT283K1
            | Self::SECT283R1
            | Self::SECT409K1
            | Self::SECT409R1
            | Self::SECT571K1
            | Self::SECT571R1
            | Self::SECP160K1
            | Self::SECP160R1
            | Self::SECP160R2
            | Self::SECP192K1
            | Self::SECP192R1
            | Self::SECP224K1
            | Self::SECP224R1
            | Self::SECP256K1
            | Self::SECP256R1
            | Self::SECP384R1
            | Self::SECP521R1
            | Self::BRAINPOOLP256R1
            | Self::BRAINPOOLP384R1
            | Self::BRAINPOOLP512R1
            | Self::X25519
            | Self::X448
            | Self::BRAINPOOLP256R1TLS13
            | Self::BRAINPOOLP384R1TLS13
            | Self::BRAINPOOLP512R1TLS13
            | Self::GC256A
            | Self::GC256B
            | Self::GC256C
            | Self::GC256D
            | Self::GC512A
            | Self::GC512B
            | Self::GC512C
            | Self::CURVESM2
            | Self::FFDHE2048
            | Self::FFDHE3072
            | Self::FFDHE4096
            | Self::FFDHE6144
            | Self::FFDHE8192
            | Self::ARBITRARY_EXPLICIT_PRIME_CURVES
            | Self::ARBITRARY_EXPLICIT_CHAR2_CURVES => KeyExchangeKind::Classical,
        }
    }

    /// Encoded client key-share length for groups modeled here.
    ///
    /// This describes the `key_exchange` bytes, excluding the group and vector
    /// length. `None` means the encoding is not modeled; it does not establish
    /// backend support. GREASE has no algorithm-defined length.
    ///
    /// Classical encodings follow [RFC 8446 section 4.2.8]; X25519MLKEM768
    /// follows [RFC 10024 section 4.1].
    ///
    /// [RFC 8446 section 4.2.8]: https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8
    /// [RFC 10024 section 4.1]: https://www.rfc-editor.org/rfc/rfc10024#section-4.1
    #[must_use]
    pub const fn tls13_client_key_share_len(self) -> Option<u16> {
        match self {
            // Uncompressed EC point: format byte, then the two coordinates.
            Self::SECP256R1 => Some(1 + 2 * 32),
            Self::SECP384R1 => Some(1 + 2 * 48),
            Self::SECP521R1 => Some(1 + 2 * 66),
            Self::X25519 => Some(32),
            Self::X448 => Some(56),
            // Finite-field DH public values are left-padded to the prime size.
            Self::FFDHE2048 => Some(2048 / 8),
            Self::FFDHE3072 => Some(3072 / 8),
            Self::FFDHE4096 => Some(4096 / 8),
            Self::FFDHE6144 => Some(6144 / 8),
            Self::FFDHE8192 => Some(8192 / 8),
            // ML-KEM-768 encapsulation key plus the X25519 public value.
            Self::X25519MLKEM768 => Some(1184 + 32),
            _ => None,
        }
    }
}
