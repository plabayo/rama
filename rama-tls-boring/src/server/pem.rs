//! Load certificate chains and verify the leaf matches its private key.
//! Read files on a blocking thread.

use rama_boring::{pkey::PKey, x509::X509};
use rama_core::{
    error::{BoxError, BoxErrorExt as _},
    graceful::WeakScope,
    io::WatchedFile,
};
use rama_crypto::cert::{certificate_expiry, ensure_credential_valid_at};
use rama_tls::server::{ServerAuthData, TlsServerConfig};
use std::{path::Path, sync::Arc, time::SystemTime};

/// Load a PEM certificate chain and its private key during server preparation.
/// A new acceptor starts with private session state on every process generation.
pub fn from_pem_files(cert: &Path, key: &Path) -> Result<TlsServerConfig, BoxError> {
    let data = ServerAuthData::from_pem_files_sync(cert, key)?;
    validate_identity(&data)?;
    Ok(TlsServerConfig::new().with_single_cert(data))
}

/// Verify that every certificate decodes and the leaf matches the private key.
pub fn validate_identity(data: &ServerAuthData) -> Result<(), BoxError> {
    if data.cert_chain.is_empty() {
        return Err(BoxError::from_static_str("empty TLS certificate chain"));
    }

    let key = PKey::private_key_from_der(data.private_key.secret_der())?;
    for (index, der) in data.cert_chain.iter().enumerate() {
        let cert = X509::from_der(der.as_ref())?;
        if index == 0 && !key.public_eq(&*cert.public_key()?) {
            return Err(BoxError::from_static_str(
                "certificate and private key do not match",
            ));
        }
    }

    Ok(())
}

/// Load one complete chain and private key from a renewal agent's PEM bundle.
pub fn from_pem_bundle(bundle: &str) -> Result<TlsServerConfig, BoxError> {
    from_pem_bundle_with_expiry(bundle).map(|(config, _)| config)
}

/// Load a bundle and report the earliest certificate expiry in Unix seconds.
pub fn from_pem_bundle_with_expiry(bundle: &str) -> Result<(TlsServerConfig, i64), BoxError> {
    let data = ServerAuthData::from_pem_bundle(bundle)?;
    validate_identity(&data)?;

    let mut expiry = i64::MAX;
    let now = SystemTime::now();
    for certificate in &data.cert_chain {
        expiry = expiry.min(certificate_expiry(certificate.as_ref())?);
        ensure_credential_valid_at(certificate.as_ref(), now)?;
    }

    Ok((TlsServerConfig::new().with_single_cert(data), expiry))
}

/// Rebuild a server when an issuer atomically replaces a leaf-first PEM
/// bundle. The last valid server stays active if a replacement is rejected.
/// Call on a blocking thread. Cancellation stops updates.
///
/// The observer receives the earliest Unix expiry after publication, or
/// `None` for a rejected reload. Pass `|_| {}` when no metrics are needed.
pub fn watch_pem_bundle<S: Send + Sync + 'static>(
    path: impl AsRef<Path>,
    scope: WeakScope,
    build: impl Fn(TlsServerConfig) -> S + Send + Sync + 'static,
    observe: impl Fn(Option<i64>) + Send + Sync + 'static,
) -> Result<WatchedFile<Arc<S>>, BoxError> {
    WatchedFile::open_observed(
        path,
        scope,
        move |pem| {
            let (config, expiry) = from_pem_bundle_with_expiry(pem)?;
            Ok((Arc::new(build(config)), expiry))
        },
        observe,
    )
}
