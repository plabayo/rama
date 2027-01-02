//! Pure ML-DSA (FIPS 204) with the Boring provider and an empty context.
//! Keys and X.509 algorithm identifiers follow RFC 9881.
use rama_boring::{
    pkey::{Id, PKey, PKeyRef, Private, Public},
    rand::rand_bytes,
    sign::{Signer, Verifier},
};
use rama_core::error::BoxError;
use zeroize::Zeroizing;

/// Select an exact parameter set independently of the untrusted input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    /// ML-DSA-44, NIST category 2.
    MlDsa44,
    /// ML-DSA-65, NIST category 3.
    MlDsa65,
    /// ML-DSA-87, NIST category 5.
    MlDsa87,
}

impl Algorithm {
    pub(crate) const fn id(self) -> Id {
        match self {
            Self::MlDsa44 => Id::ML_DSA_44,
            Self::MlDsa65 => Id::ML_DSA_65,
            Self::MlDsa87 => Id::ML_DSA_87,
        }
    }

    pub(crate) const fn oid(self) -> &'static [u8; 9] {
        match self {
            Self::MlDsa44 => &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 17],
            Self::MlDsa65 => &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 18],
            Self::MlDsa87 => &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 19],
        }
    }

    /// Length of the complete DER SubjectPublicKeyInfo.
    #[must_use]
    pub const fn spki_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312 + 22,
            Self::MlDsa65 => 1952 + 22,
            Self::MlDsa87 => 2592 + 22,
        }
    }

    /// Fixed length of one signature in bytes.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    /// Generate a fresh private key using BoringSSL's RNG and seed decoder.
    pub fn generate_key(self) -> Result<PKey<Private>, BoxError> {
        self.key_from_random(rand_bytes)
    }

    fn key_from_random(
        self,
        fill: impl FnOnce(&mut [u8]) -> Result<(), rama_boring::error::ErrorStack>,
    ) -> Result<PKey<Private>, BoxError> {
        // RFC 9881 §6. PKCS #8 v1 with absent parameters and the implicit
        // [0] seed choice. Fill the seed in place. Only BoringSSL expands it.
        const PREFIX: &[u8] = b"\x30\x34\x02\x01\x00\x30\x0b\x06\x09";
        const SEED_TAG: &[u8] = b"\x04\x22\x80\x20";
        let mut der = Zeroizing::new([0u8; 54]);
        let (header, seed) = der.split_at_mut(22);
        let (prefix, rest) = header.split_at_mut(PREFIX.len());
        let (oid, tag) = rest.split_at_mut(self.oid().len());
        prefix.copy_from_slice(PREFIX);
        oid.copy_from_slice(self.oid());
        tag.copy_from_slice(SEED_TAG);
        fill(seed)?;
        let key = PKey::private_key_from_pkcs8(&der[..])?;
        if key.id() != self.id() {
            return Err("unexpected ML-DSA private key type".into());
        }
        Ok(key)
    }

    /// Sign a message in pure mode with an empty context.
    pub fn sign(self, key: &PKeyRef<Private>, message: &[u8]) -> Result<Vec<u8>, BoxError> {
        if key.id() != self.id() {
            return Err("unexpected ML-DSA private key type".into());
        }
        Ok(Signer::new_without_digest(key)?.sign_oneshot_to_vec(message)?)
    }
}

/// Validated public key for pure ML-DSA.
#[derive(Clone)]
pub struct VerificationKey(Algorithm, PKey<Public>);

impl VerificationKey {
    /// Accept exactly one canonical RFC 9881 SubjectPublicKeyInfo.
    pub fn from_spki(algorithm: Algorithm, der: &[u8]) -> Result<Self, BoxError> {
        if der.len() != algorithm.spki_len() {
            return Err("invalid ML-DSA SPKI length".into());
        }
        let key = PKey::public_key_from_der(der)?;
        if key.id() != algorithm.id() || key.public_key_to_der()? != der {
            return Err("invalid ML-DSA SPKI".into());
        }
        Ok(Self(algorithm, key))
    }

    /// Return the verified parameter set.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.0
    }

    /// Serialize the canonical DER SubjectPublicKeyInfo.
    pub fn to_spki(&self) -> Result<Vec<u8>, BoxError> {
        Ok(self.1.public_key_to_der()?)
    }

    /// Borrow the provider's public key.
    pub fn as_key(&self) -> &PKeyRef<Public> {
        &self.1
    }

    /// Check a pure ML-DSA signature with an empty context.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool, BoxError> {
        if signature.len() != self.0.signature_len() {
            return Ok(false);
        }
        Ok(Verifier::new_without_digest(&self.1)?.verify_oneshot(signature, message)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_9881_seed_and_public_key() -> Result<(), BoxError> {
        // RFC 9881 Appendix C, SHA-256 of the full DER SPKI for the ML-DSA-44 example.
        let key = Algorithm::MlDsa44.key_from_random(|seed| {
            for (byte, i) in seed.iter_mut().zip(0_u8..) {
                *byte = i;
            }
            Ok(())
        })?;
        let digest = rama_boring::sha::sha256(&key.public_key_to_der()?);
        assert_eq!(
            digest,
            [
                0x83, 0x78, 0x32, 0x70, 0x8c, 0x52, 0x36, 0xd9, 0x51, 0x58, 0x1f, 0x1f, 0xdd, 0xf2,
                0xb7, 0x99, 0x91, 0xb3, 0x42, 0x4a, 0x04, 0x86, 0xd1, 0x6d, 0xa1, 0xdd, 0xad, 0x0f,
                0xd6, 0x97, 0x01, 0xbe
            ]
        );
        Ok(())
    }

    #[test]
    fn round_trip_and_reject_wrong_input() -> Result<(), BoxError> {
        let algorithms = [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];
        for alg in algorithms {
            let key = alg.generate_key()?;
            let mut spki = key.public_key_to_der()?;
            let public = VerificationKey::from_spki(alg, &spki)?;
            assert_eq!(public.to_spki()?, spki);
            let sig = alg.sign(&key, b"example")?;
            assert_eq!(sig.len(), alg.signature_len());
            assert!(public.verify(b"example", &sig)?);
            assert!(!public.verify(b"other", &sig)?);
            assert!(!public.verify(b"example", &sig[1..])?);
            let other = alg.generate_key()?;
            assert!(!public.verify(b"example", &alg.sign(&other, b"example")?)?);
            for wrong in algorithms.into_iter().filter(|v| *v != alg) {
                wrong.sign(&key, b"example").unwrap_err();
                assert!(VerificationKey::from_spki(wrong, &spki).is_err());
            }
            spki.push(0);
            assert!(VerificationKey::from_spki(alg, &spki).is_err());
        }
        Ok(())
    }
}
