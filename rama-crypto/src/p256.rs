//! P-256 interoperability using the Boring provider. ES256 signatures here
//! are the 64-byte R || S representation from RFC 7518 §3.4, not ASN.1 DER.
use crate::dep::boring::{
    bn::BigNum,
    ec::EcKey,
    ecdsa::EcdsaSig,
    nid::Nid,
    pkey::{HasPublic, PKey, PKeyRef, Private, Public},
    sha::sha256,
};
use rama_core::error::BoxError;

pub(crate) fn checked<T: HasPublic>(key: &PKeyRef<T>) -> Result<EcKey<T>, BoxError> {
    let ec = key.ec_key()?;
    if ec.group().curve_name() != Some(Nid::X9_62_PRIME256V1) {
        return Err("expected P-256 key".into());
    }
    ec.check_key()?;
    Ok(ec)
}

/// Validated named-curve public key with a canonical uncompressed SPKI.
#[derive(Clone)]
pub struct VerificationKey(PKey<Public>);

impl VerificationKey {
    /// Accept exactly one DER SubjectPublicKeyInfo (RFC 5480). Reject
    /// compressed points, alternate curves and any unconsumed suffix.
    pub fn from_spki(der: &[u8]) -> Result<Self, BoxError> {
        if der.len() != 91 {
            return Err("expected uncompressed P-256 SPKI".into());
        }
        let key = PKey::public_key_from_der(der)?;
        checked(&key)?;
        if key.public_key_to_der()? != der {
            return Err("non-canonical SPKI".into());
        }
        Ok(Self(key))
    }

    /// Export the complete DER, including the algorithm and curve identifier.
    pub fn to_spki(&self) -> Result<Vec<u8>, BoxError> {
        Ok(self.0.public_key_to_der()?)
    }

    /// Borrow the native key without serializing it.
    pub fn as_key(&self) -> &PKeyRef<Public> {
        &self.0
    }

    /// Verify a message, hashing it once. Provider errors propagate separately.
    pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> Result<bool, BoxError> {
        let (r, s) = signature.split_at(32);
        let sig =
            EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?;
        let key = self.0.ec_key()?;
        Ok(sig.verify(&sha256(message), &key)?)
    }
}

/// Sign a message with ECDSA and SHA-256, padding each integer to 32 bytes.
pub fn sign(key: &PKeyRef<Private>, message: &[u8]) -> Result<[u8; 64], BoxError> {
    let key = checked(key)?;
    let sig = EcdsaSig::sign(&sha256(message), &key)?;
    let mut bytes = [0; 64];
    bytes[..32].copy_from_slice(&sig.r().to_vec_padded(32)?);
    bytes[32..].copy_from_slice(&sig.s().to_vec_padded(32)?);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dep::boring::ec::EcGroup;

    #[test]
    fn signatures_are_bound_to_the_message_and_curve() -> Result<(), BoxError> {
        let make = |nid| -> Result<_, BoxError> {
            let group = EcGroup::from_curve_name(nid)?;
            Ok(PKey::from_ec_key(EcKey::generate(&group)?)?)
        };
        let key = make(Nid::X9_62_PRIME256V1)?;
        let mut der = key.public_key_to_der()?;
        let public = VerificationKey::from_spki(&der)?;
        assert_eq!(public.to_spki()?, der);
        let sig = sign(&key, b"example")?;
        assert!(public.verify(b"example", &sig)?);
        assert!(!public.verify(b"changed", &sig)?);
        der.push(0);
        assert!(VerificationKey::from_spki(&der).is_err());
        let other = make(Nid::SECP384R1)?;
        sign(&other, b"example").unwrap_err();
        assert!(VerificationKey::from_spki(&other.public_key_to_der()?).is_err());
        Ok(())
    }
}
