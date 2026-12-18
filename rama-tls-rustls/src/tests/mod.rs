#[cfg(any(feature = "aws-lc", feature = "ring"))]
mod e2e;
#[cfg(any(feature = "aws-lc", feature = "ring"))]
pub(crate) mod keylog;

#[cfg(not(any(feature = "aws-lc", feature = "ring")))]
#[test]
fn missing_provider_returns_a_configuration_error() {
    let error = crate::default_crypto_provider().unwrap_err();
    assert!(
        error
            .to_string()
            .contains("install a rustls CryptoProvider")
    );
}
