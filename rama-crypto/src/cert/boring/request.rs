//! PKCS #10 for an existing P-256 or ML-DSA key. The request proves key possession.
//! Authorization, proof freshness and the issued identity are separate decisions.
//! This profile intentionally accepts no extension requests or other attributes.
use super::{
    CertificateAuthorityData, CertificateKeyKind, LeafCertRequest, LeafCertUsage,
    build_leaf_with_key, serialize_cert, validate_leaf_request,
};
use crate::{mldsa, p256, pki_types::CertificateDer};
use rama_boring::{
    hash::MessageDigest,
    pkey::{PKey, PKeyRef, Private, Public},
    x509::{X509, X509NameRef, X509Req},
};
use rama_core::error::BoxError;
use x509_parser::{
    oid_registry::OID_SIG_ECDSA_WITH_SHA256,
    prelude::{FromDer as _, X509CertificationRequest},
};

/// Produce one DER-encoded request. Bind any challenge in the signed subject.
pub fn request_p256(key: &PKeyRef<Private>, subject: &X509NameRef) -> Result<Vec<u8>, BoxError> {
    p256::checked(key)?;
    let mut csr = X509Req::builder()?;
    csr.set_version(0)?;
    csr.set_subject_name(subject)?;
    csr.set_pubkey(key)?;
    csr.sign(key, MessageDigest::sha256())?;
    Ok(csr.build().to_der()?)
}

/// Produce a pure ML-DSA request (RFC 9881).
pub fn request_mldsa(
    algorithm: mldsa::Algorithm,
    key: &PKeyRef<Private>,
    subject: &X509NameRef,
) -> Result<Vec<u8>, BoxError> {
    if key.id() != algorithm.id() {
        return Err("expected ML-DSA key".into());
    }
    let mut csr = X509Req::builder()?;
    csr.set_version(0)?;
    csr.set_subject_name(subject)?;
    csr.set_pubkey(key)?;
    csr.sign_without_digest(key)?;
    Ok(csr.build().to_der()?)
}

/// A verified proof of possession. The subject remains untrusted caller input.
/// A proof alone provides no replay protection. Check freshness and
/// authorize the key before issuing.
pub struct VerifiedRequest<K> {
    request: X509Req,
    key: K,
}

/// A verified ECDSA/SHA-256 proof.
pub type VerifiedP256Request = VerifiedRequest<p256::VerificationKey>;

/// A verified ML-DSA proof.
pub type VerifiedMlDsaRequest = VerifiedRequest<mldsa::VerificationKey>;

impl<K> VerifiedRequest<K> {
    /// The signed subject, for application-level challenge verification.
    pub fn subject(&self) -> &X509NameRef {
        self.request.subject_name()
    }

    /// The key that proved possession.
    pub fn key(&self) -> &K {
        &self.key
    }

    fn parse(
        der: &[u8],
        signature_oid: &[u8],
        decode: impl FnOnce(&[u8]) -> Result<K, BoxError>,
        as_key: fn(&K) -> &PKeyRef<Public>,
    ) -> Result<Self, BoxError> {
        let (tail, parsed) = X509CertificationRequest::from_der(der)?;
        let info = &parsed.certification_request_info;
        if !tail.is_empty()
            || info.version.0 != 0
            || !info.attributes().is_empty()
            || parsed.signature_algorithm.algorithm.as_bytes() != signature_oid
            || parsed.signature_algorithm.parameters.is_some()
            || parsed.signature_value.unused_bits != 0
        {
            return Err("unsupported PKCS #10 request profile".into());
        }
        let key = decode(info.subject_pki.raw)?;
        let request = X509Req::from_der(der)?;
        let public = request.public_key()?;
        if request.version() != 0
            || !public.public_eq(as_key(&key))
            || request.to_der()? != der
            || !request.verify(as_key(&key))?
        {
            return Err("invalid PKCS #10 request".into());
        }
        Ok(Self { request, key })
    }
}

impl VerifiedP256Request {
    /// Parse one complete P-256 PKCS #10 request without attributes.
    pub fn from_der(der: &[u8]) -> Result<Self, BoxError> {
        Self::parse(
            der,
            OID_SIG_ECDSA_WITH_SHA256.as_bytes(),
            p256::VerificationKey::from_spki,
            p256::VerificationKey::as_key,
        )
    }

    /// Issue only client authentication using issuer-selected policy.
    pub fn issue_client_leaf(
        &self,
        ca: &CertificateAuthorityData,
        policy: &LeafCertRequest,
    ) -> Result<CertificateDer<'static>, BoxError> {
        issue(ca, policy, CertificateKeyKind::EcP256, self.key.as_key())
    }
}

impl VerifiedMlDsaRequest {
    /// Parse one complete ML-DSA PKCS #10 request without attributes.
    pub fn from_der(algorithm: mldsa::Algorithm, der: &[u8]) -> Result<Self, BoxError> {
        Self::parse(
            der,
            algorithm.oid(),
            |spki| mldsa::VerificationKey::from_spki(algorithm, spki),
            mldsa::VerificationKey::as_key,
        )
    }

    /// Issue only client authentication using issuer-selected policy.
    pub fn issue_client_leaf(
        &self,
        ca: &CertificateAuthorityData,
        policy: &LeafCertRequest,
    ) -> Result<CertificateDer<'static>, BoxError> {
        let kind = match self.key.algorithm() {
            mldsa::Algorithm::MlDsa44 => CertificateKeyKind::MlDsa44,
            mldsa::Algorithm::MlDsa65 => CertificateKeyKind::MlDsa65,
            mldsa::Algorithm::MlDsa87 => CertificateKeyKind::MlDsa87,
        };
        issue(ca, policy, kind, self.key.as_key())
    }
}

// Never copy requested subjects or extensions to the leaf.
fn issue(
    ca: &CertificateAuthorityData,
    policy: &LeafCertRequest,
    kind: CertificateKeyKind,
    public: &PKeyRef<Public>,
) -> Result<CertificateDer<'static>, BoxError> {
    if policy.config.key_kind != kind {
        return Err("client policy requires a different key type".into());
    }
    validate_leaf_request(policy, LeafCertUsage::ClientAuth)?;
    let issuer = X509::from_der(ca.certificate_chain()[0].as_ref())?;
    let signing_key = PKey::private_key_from_der(ca.private_key().secret_der())?;
    let leaf = build_leaf_with_key(
        policy,
        Some(&issuer),
        LeafCertUsage::ClientAuth,
        public,
        &signing_key,
    )?;
    serialize_cert(&leaf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::boring::{generate_certificate_authority, generate_certificate_key};
    use rama_boring::{nid::Nid, x509::X509Name};

    #[test]
    fn openssl_requests_must_fit_the_enrollment_profile() -> Result<(), BoxError> {
        let der = include_bytes!("fixtures/openssl-p256.der");
        let proof = VerifiedP256Request::from_der(der)?;
        let name = proof.subject().entries().next().unwrap();
        assert_eq!(name.data().as_slice(), b"fixture");
        assert!(VerifiedP256Request::from_der(&der[..der.len() - 1]).is_err());
        let requested_ca = include_bytes!("fixtures/openssl-extension.der");
        assert!(VerifiedP256Request::from_der(requested_ca).is_err());
        Ok(())
    }

    #[test]
    fn mldsa_renewal_uses_authorized_identity_and_original_key() -> Result<(), BoxError> {
        for (alg, kind) in [
            (mldsa::Algorithm::MlDsa44, CertificateKeyKind::MlDsa44),
            (mldsa::Algorithm::MlDsa65, CertificateKeyKind::MlDsa65),
            (mldsa::Algorithm::MlDsa87, CertificateKeyKind::MlDsa87),
        ] {
            let key = generate_certificate_key(kind)?;
            let mut name = X509Name::builder()?;
            name.append_entry_by_nid(Nid::COMMONNAME, "untrusted")?;
            let mut der = request_mldsa(alg, &key, &name.build())?;
            assert!(VerifiedP256Request::from_der(&der).is_err());
            for other in [
                mldsa::Algorithm::MlDsa44,
                mldsa::Algorithm::MlDsa65,
                mldsa::Algorithm::MlDsa87,
            ] {
                if other != alg {
                    assert!(VerifiedMlDsaRequest::from_der(other, &der).is_err());
                }
            }
            let proof = VerifiedMlDsaRequest::from_der(alg, &der)?;
            let ca = generate_certificate_authority(crate::cert::SelfSignedCaConfig {
                key_kind: kind,
                ..Default::default()
            })?;
            let mut policy = LeafCertRequest::default();
            policy.identities.clear();
            policy.config.subject.common_name = Some("approved".into());
            policy.config.key_kind = kind;
            let leaf = proof.issue_client_leaf(&ca, &policy)?;
            let parsed = crate::cert::parse_certificate_der(leaf.as_ref())?;
            assert_eq!(parsed.public_key().raw, key.public_key_to_der()?);
            assert_eq!(
                parsed
                    .subject()
                    .iter_common_name()
                    .next()
                    .unwrap()
                    .as_str()?,
                "approved"
            );
            let usage = parsed.extended_key_usage()?.unwrap().value;
            assert!(usage.client_auth && !usage.server_auth && !parsed.is_ca());
            assert!(parsed.subject_alternative_name()?.is_none());
            let issuer = X509::from_der(&ca.certificate_chain()[0])?;
            let issuer_key = issuer.public_key()?;
            assert!(X509::from_der(&leaf)?.verify(&issuer_key)?);
            policy.config.key_kind = CertificateKeyKind::EcP384;
            proof.issue_client_leaf(&ca, &policy).unwrap_err();
            der.push(0);
            assert!(VerifiedMlDsaRequest::from_der(alg, &der).is_err());
            der.pop();
            *der.last_mut().unwrap() ^= 1;
            assert!(VerifiedMlDsaRequest::from_der(alg, &der).is_err());
        }
        Ok(())
    }

    #[test]
    fn renewal_uses_authorized_identity_and_original_key() -> Result<(), BoxError> {
        let key = generate_certificate_key(CertificateKeyKind::EcP256)?;
        let mut name = X509Name::builder()?;
        name.append_entry_by_nid(Nid::COMMONNAME, "untrusted")?;
        let mut der = request_p256(&key, &name.build())?;
        let proof = VerifiedP256Request::from_der(&der)?;
        let ca = generate_certificate_authority(Default::default())?;
        let mut policy = LeafCertRequest::default();
        policy.identities.clear();
        policy.config.subject.common_name = Some("approved".into());
        let leaf = proof.issue_client_leaf(&ca, &policy)?;
        let parsed = crate::cert::parse_certificate_der(leaf.as_ref())?;
        assert_eq!(parsed.public_key().raw, key.public_key_to_der()?);
        assert_eq!(
            parsed
                .subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()?,
            "approved"
        );
        let usage = parsed.extended_key_usage()?.unwrap().value;
        assert!(usage.client_auth && !usage.server_auth && !parsed.is_ca());
        assert!(parsed.subject_alternative_name()?.is_none());
        let issuer = X509::from_der(&ca.certificate_chain()[0])?;
        let issuer_key = issuer.public_key()?;
        assert!(X509::from_der(&leaf)?.verify(&issuer_key)?);
        policy.config.key_kind = CertificateKeyKind::EcP384;
        proof.issue_client_leaf(&ca, &policy).unwrap_err();
        der.push(0);
        assert!(VerifiedP256Request::from_der(&der).is_err());
        der.pop();
        *der.last_mut().unwrap() ^= 1;
        assert!(VerifiedP256Request::from_der(&der).is_err());
        Ok(())
    }
}
