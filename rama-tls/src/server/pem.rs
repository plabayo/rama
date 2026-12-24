//! Backend-independent decoding of server credentials.

use super::ServerAuthData;
use rama_core::error::{BoxError, BoxErrorExt as _, ErrorContext as _};
use rama_crypto::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use std::path::Path;

impl ServerAuthData {
    /// Decode separate PEM inputs. The TLS provider must check the key pair.
    pub fn from_pem(cert: &[u8], key: &[u8]) -> Result<Self, BoxError> {
        let cert_chain = CertificateDer::pem_slice_iter(cert).collect::<Result<Vec<_>, _>>()?;
        let private_key = PrivateKeyDer::from_pem_slice(key)?;
        Self::from_pem_parts(cert_chain, private_key)
    }

    /// Read a chain and key from local PEM files on a blocking thread.
    pub fn from_pem_files_sync(cert: &Path, key: &Path) -> Result<Self, BoxError> {
        let cert_chain = CertificateDer::pem_file_iter(cert)
            .context("parse cert file")?
            .collect::<Result<Vec<_>, _>>()
            .context("collect certificates")?;
        let private_key = PrivateKeyDer::from_pem_file(key).context("parse private key file")?;

        Self::from_pem_parts(cert_chain, private_key)
    }

    fn from_pem_parts(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, BoxError> {
        if chain.is_empty() {
            return Err(BoxError::from_static_str("empty TLS certificate chain"));
        }

        Ok(Self::new(chain, key))
    }

    /// Decode a leaf-first chain followed by exactly one private key.
    /// The caller must validate time and key agreement before publication.
    pub fn from_pem_bundle(bundle: &str) -> Result<Self, BoxError> {
        let bundle = bundle.strip_prefix('\u{feff}').unwrap_or(bundle);
        let mut certificate = false;
        let mut private_key = false;
        for line in bundle.lines().map(str::trim_end) {
            if line == "-----BEGIN CERTIFICATE-----" {
                if private_key {
                    return Err(BoxError::from_static_str("certificate after private key"));
                }
                certificate = true;
            } else if line.starts_with("-----BEGIN ") && line.ends_with("PRIVATE KEY-----") {
                if private_key || !certificate {
                    return Err(BoxError::from_static_str(
                        "expected a leaf-first certificate chain followed by one private key",
                    ));
                }
                private_key = true;
            }
        }
        if !private_key {
            return Err(BoxError::from_static_str("missing private key"));
        }

        Self::from_pem(bundle.as_bytes(), bundle.as_bytes())
    }
}
