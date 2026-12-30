//! Cryptographic digests of byte sequences.

use sha2::{Digest, Sha256};

/// Incremental SHA-256 using the same RustCrypto implementation as [sha256_slices].
#[derive(Clone, Default)]
pub struct Sha256State(Sha256);

impl Sha256State {
    /// Feed the next bytes without buffering the complete message.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Consume the state and return the full digest.
    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// Compute SHA-256 over consecutive byte slices without concatenating them.
pub fn sha256_slices<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut digest = Sha256State::default();
    for part in parts {
        digest.update(part);
    }
    digest.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_slices_standard_vector_across_parts() {
        assert_eq!(
            sha256_slices([b"a".as_slice(), b"", b"bc"]),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }
}
