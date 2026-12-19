//! CRC32C (Castagnoli) for PROXY v2 and UDP APC (RFC 9868 §11.3).

const POLY: u32 = 0x82F63B78;

const TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut crc = i;
        let mut j = 0;
        while j < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ POLY
            } else {
                crc >> 1
            };
            j += 1;
        }
        table[i as usize] = crc;
        i += 1;
    }
    table
};

// Slicing by eight removes the serial dependency between adjacent
// bytes. Each subsequent table includes one more zero byte of advance.
const SLICES: [[u32; 256]; 8] = {
    let mut tables = [TABLE; 8];
    let mut i = 1;
    while i < 8 {
        let mut j = 0;
        while j < 256 {
            let prev = tables[i - 1][j];
            tables[i][j] = (prev >> 8) ^ TABLE[(prev & 255) as usize];
            j += 1;
        }
        i += 1;
    }
    tables
};

/// Incremental CRC32C (Castagnoli) hasher.
#[derive(Debug, Clone, Copy)]
pub struct Crc32cHasher {
    state: u32,
}

impl Default for Crc32cHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32cHasher {
    pub const fn new() -> Self {
        Self {
            state: 0xFFFF_FFFFu32,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut crc = self.state;
        let (words, tail) = data.as_chunks::<8>();
        for &[a, b, c, d, e, f, g, h] in words {
            let [w, x, y, z] = crc.to_le_bytes();
            crc = SLICES[7][usize::from(a ^ w)]
                ^ SLICES[6][usize::from(b ^ x)]
                ^ SLICES[5][usize::from(c ^ y)]
                ^ SLICES[4][usize::from(d ^ z)]
                ^ SLICES[3][usize::from(e)]
                ^ SLICES[2][usize::from(f)]
                ^ SLICES[1][usize::from(g)]
                ^ SLICES[0][usize::from(h)];
        }
        for &b in tail {
            let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
            crc = (crc >> 8) ^ TABLE[idx];
        }
        self.state = crc;
    }

    pub fn finalize(self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(data: &[u8]) -> u32 {
        let mut h = Crc32cHasher::new();
        h.update(data);
        h.finalize()
    }

    #[test]
    fn known_vectors() {
        // RFC 3720 / iSCSI test vectors for CRC32C.
        assert_eq!(hash(b""), 0);
        assert_eq!(hash(b"a"), 0xC1D04330);
        // 32 zero bytes
        assert_eq!(hash(&[0u8; 32]), 0x8A9136AA);
        // 32 0xff bytes
        assert_eq!(hash(&[0xFFu8; 32]), 0x62A8AB43);
        // 0..31
        let mut buf = [0u8; 32];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert_eq!(hash(&buf), 0x46DD794E);
    }

    #[test]
    fn slicing_matches_bitwise_recurrence() {
        let data: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        let mut crc = u32::MAX;
        for (i, &byte) in data.iter().enumerate() {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 == 0 {
                    crc >> 1
                } else {
                    (crc >> 1) ^ POLY
                };
            }
            if !(128..4080).contains(&i) {
                assert_eq!(hash(&data[..=i]), !crc);
            }
        }
    }

    #[test]
    fn hasher_splits_match_oneshot() {
        // Feeding the same bytes in two pieces must match the one-shot result.
        let data = b"the quick brown fox jumps over the lazy dog";
        let oneshot = hash(data);
        for split in 0..=data.len() {
            let mut h = Crc32cHasher::new();
            h.update(&data[..split]);
            h.update(&data[split..]);
            assert_eq!(h.finalize(), oneshot, "split at {split}");
        }
    }
}
