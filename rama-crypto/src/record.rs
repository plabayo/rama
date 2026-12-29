//! Authenticated encryption for persistent records.
//! Bind records to their application and logical key using associated data.
//! Use an independent key, and rotate before 2^32 writes per key.

use rama_core::error::{BoxError, ErrorContext as _};

pub mod storage;

const VERSION: &[u8] = b"rama-record-v1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const PREFIX_LEN: usize = VERSION.len() + NONCE_LEN;

#[cfg(feature = "aws-lc")]
use aws_lc_rs as provider;

#[cfg(all(not(feature = "aws-lc"), feature = "ring"))]
use ring as provider;

#[cfg(any(feature = "aws-lc", feature = "ring"))]
use provider::{
    aead,
    rand::{SecureRandom as _, SystemRandom},
};

#[cfg(not(any(feature = "aws-lc", feature = "ring")))]
use rama_boring::{
    aead::{AeadKey, Algorithm},
    rand::rand_bytes,
};

/// A reusable AES-256-GCM key. All providers use the same record format.
pub struct RecordKey {
    #[cfg(any(feature = "aws-lc", feature = "ring"))]
    key: aead::LessSafeKey,
    #[cfg(not(any(feature = "aws-lc", feature = "ring")))]
    key: AeadKey,
}

impl RecordKey {
    pub fn new(key: &[u8]) -> Result<Self, BoxError> {
        let key = <&[u8; 32]>::try_from(key).context("expected a 32-byte storage key")?;

        #[cfg(any(feature = "aws-lc", feature = "ring"))]
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, key).context("prepare storage key")?,
        );

        #[cfg(not(any(feature = "aws-lc", feature = "ring")))]
        let key = AeadKey::new(Algorithm::Aes256Gcm, key)?;

        Ok(Self { key })
    }

    pub fn open(&self, key: &[u8], data: &mut Vec<u8>) -> Result<(), BoxError> {
        let bytes = data
            .strip_prefix(VERSION)
            .context("unknown encrypted record")?;
        let nonce = *bytes.first_chunk::<NONCE_LEN>().context("missing nonce")?;
        let aad = [VERSION, key].concat();

        #[cfg(any(feature = "aws-lc", feature = "ring"))]
        let len = self
            .key
            .open_within(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                data,
                PREFIX_LEN..,
            )
            .context("record authentication failed")?
            .len();

        #[cfg(not(any(feature = "aws-lc", feature = "ring")))]
        let len = {
            let len = self
                .key
                .open_in_place(&nonce, &aad, &mut data[PREFIX_LEN..])
                .context("record authentication failed")?
                .len();
            data.copy_within(PREFIX_LEN..PREFIX_LEN + len, 0);
            len
        };

        // In-place decoding can leave a second copy beyond the plaintext.
        zeroize::Zeroize::zeroize(&mut data[len..]);
        data.truncate(len);
        Ok(())
    }

    pub fn seal(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, BoxError> {
        let mut nonce = [0u8; NONCE_LEN];

        #[cfg(any(feature = "aws-lc", feature = "ring"))]
        SystemRandom::new()
            .fill(&mut nonce)
            .context("storage randomness")?;

        #[cfg(not(any(feature = "aws-lc", feature = "ring")))]
        rand_bytes(&mut nonce)?;

        self.seal_with_nonce(key, data, nonce)
    }

    fn seal_with_nonce(
        &self,
        key: &[u8],
        data: &[u8],
        nonce: [u8; NONCE_LEN],
    ) -> Result<Vec<u8>, BoxError> {
        let aad = [VERSION, key].concat();
        let mut record = Vec::with_capacity(PREFIX_LEN + data.len() + TAG_LEN);
        record.extend_from_slice(VERSION);
        record.extend_from_slice(&nonce);
        record.extend_from_slice(data);

        #[cfg(any(feature = "aws-lc", feature = "ring"))]
        {
            let tag = self
                .key
                .seal_in_place_separate_tag(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::from(aad),
                    &mut record[PREFIX_LEN..],
                )
                .context("encrypt record")?;
            record.extend_from_slice(tag.as_ref());
        }

        #[cfg(not(any(feature = "aws-lc", feature = "ring")))]
        {
            record.resize(record.len() + TAG_LEN, 0);
            self.key
                .seal_in_place(&nonce, &aad, &mut record[PREFIX_LEN..])?;
        }

        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cross-check the wire format against an independent AES-256-GCM
    // implementation with AAD "rama-record-v1identity".
    #[test]
    fn compatible_record_format() -> Result<(), BoxError> {
        let key = RecordKey::new(&[7; 32])?;
        let mut record = key.seal_with_nonce(b"identity", b"hello", [9; NONCE_LEN])?;
        assert_eq!(
            &record[PREFIX_LEN..],
            &[
                79, 224, 232, 248, 209, 61, 138, 131, 47, 119, 4, 251, 218, 76, 45, 12, 51, 3, 198,
                9, 95
            ]
        );
        key.open(b"identity", &mut record)?;
        assert_eq!(record, b"hello");
        Ok(())
    }

    #[test]
    fn authenticated_roundtrip() -> Result<(), BoxError> {
        assert!(RecordKey::new(&[1; 31]).is_err());
        let key = RecordKey::new(&[7; 32])?;
        for input in [b"".as_slice(), b"x", &[0xaa; 512]] {
            let mut record = key.seal(b"identity", input)?;
            assert_eq!(record.len(), PREFIX_LEN + input.len() + TAG_LEN);
            assert!(key.open(b"other", &mut record.clone()).is_err());
            for n in 0..PREFIX_LEN + TAG_LEN {
                assert!(key.open(b"identity", &mut record[..n].to_vec()).is_err());
            }
            key.open(b"identity", &mut record)?;
            assert_eq!(record, input);
        }
        Ok(())
    }
}
