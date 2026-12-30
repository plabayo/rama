//! PKCS #10 for an existing P-256 key. The request proves key possession.
//! Authorization, proof freshness and the issued identity are separate decisions.
//! This profile intentionally accepts no extension requests or other attributes.
use super::{
    CertificateAuthorityData, CertificateKeyKind, LeafCertRequest, LeafCertUsage,
    build_leaf_with_key, serialize_cert, validate_leaf_request,
};
use crate::{p256, pki_types::CertificateDer};
use rama_boring::{
    hash::MessageDigest,
    pkey::{PKey, PKeyRef, Private},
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

/// A verified ECDSA/SHA-256 proof. The subject remains untrusted caller input.
/// Check the binding and authorize [Self::key] against the enrollment record
/// before issuing. This type carries no authorization or replay protection.
pub struct VerifiedP256Request {
    request: X509Req,
    key: p256::VerificationKey,
}

impl VerifiedP256Request {
    /// Parse one complete v1 DER request. Reject unsupported algorithms and
    /// attributes before using the public key for verification.
    pub fn from_der(der: &[u8]) -> Result<Self, BoxError> {
        let (tail, parsed) = X509CertificationRequest::from_der(der)?;
        let info = &parsed.certification_request_info;
        if !tail.is_empty()
            || info.version.0 != 0
            || !info.attributes().is_empty()
            || parsed.signature_algorithm.algorithm != OID_SIG_ECDSA_WITH_SHA256
            || parsed.signature_algorithm.parameters.is_some()
            || parsed.signature_value.unused_bits != 0
        {
            return Err("unsupported PKCS #10 request profile".into());
        }
        let key = p256::VerificationKey::from_spki(info.subject_pki.raw)?;
        let request = X509Req::from_der(der)?;
        let public = request.public_key()?;
        if request.version() != 0
            || !public.public_eq(key.as_key())
            || request.to_der()? != der
            || !request.verify(key.as_key())?
        {
            return Err("invalid PKCS #10 request".into());
        }
        Ok(Self { request, key })
    }

    /// The signed subject, for application-level challenge verification.
    pub fn subject(&self) -> &X509NameRef {
        self.request.subject_name()
    }

    /// The key that proved possession.
    pub fn key(&self) -> &p256::VerificationKey {
        &self.key
    }

    /// Issue only client authentication, using issuer-selected policy.
    /// No requested subject or extensions are copied. The device keeps its key.
    pub fn issue_client_leaf(
        &self,
        ca: &CertificateAuthorityData,
        policy: &LeafCertRequest,
    ) -> Result<CertificateDer<'static>, BoxError> {
        if policy.config.key_kind != CertificateKeyKind::EcP256 {
            return Err("client policy requires a different key type".into());
        }
        validate_leaf_request(policy, LeafCertUsage::ClientAuth)?;
        let issuer = X509::from_der(ca.certificate_chain()[0].as_ref())?;
        let signing_key = PKey::private_key_from_der(ca.private_key().secret_der())?;
        let leaf = build_leaf_with_key(
            policy,
            Some(&issuer),
            LeafCertUsage::ClientAuth,
            self.key.as_key(),
            &signing_key,
        )?;
        serialize_cert(&leaf)
    }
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
