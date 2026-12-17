/// Incremental Internet checksum (RFC 1071).
///
/// Slice boundaries may occur between the two bytes of a word. Odd trailing
/// bytes are padded with zero only when [`Self::finish`] is called.
#[derive(Debug, Clone, Default)]
pub struct InternetChecksum {
    sum: u16,
    high: Option<u8>,
}

impl InternetChecksum {
    /// Start a checksum.
    #[must_use]
    pub const fn new() -> Self {
        Self { sum: 0, high: None }
    }

    /// Add bytes in network order.
    #[inline]
    pub fn update(&mut self, mut bytes: &[u8]) {
        if let Some(high) = self.high {
            let Some((&low, rest)) = bytes.split_first() else {
                return;
            };
            self.add(u16::from_be_bytes([high, low]));
            bytes = rest;
        }

        // RFC 1071 §2. Sum native-endian words in parallel, then fold and
        // convert once per block. Even all-ones input fits comfortably in
        // u64. An even block size keeps the odd byte at the very end.
        self.high = None;
        for block in bytes.chunks(1 << 16) {
            let (words, tail) = block.as_chunks::<4>();
            let mut sum = words
                .iter()
                .map(|&word| u64::from(u32::from_ne_bytes(word)))
                .sum::<u64>();
            if let Some(pair) = tail.first_chunk::<2>() {
                sum += u64::from(u16::from_ne_bytes(*pair));
            }
            if tail.len() % 2 != 0 {
                self.high = tail.last().copied();
            }
            // At most 2^14 words give a sum below 2^46. Folding to 32 bits
            // leaves less than 2^32 + 2^14, so two 16-bit folds suffice.
            sum = (sum & 0xffff_ffff) + (sum >> 32);
            sum = (sum & 0xffff) + (sum >> 16);
            sum = (sum & 0xffff) + (sum >> 16);
            self.add(u16::from_be(sum as u16));
        }
    }

    #[inline]
    fn add(&mut self, word: u16) {
        let (sum, carry) = self.sum.overflowing_add(word);
        self.sum = sum + u16::from(carry);
    }

    /// Complemented checksum, suitable for writing in network byte order.
    /// Checking a complete valid message including its checksum yields zero.
    #[must_use]
    #[inline]
    pub fn finish(mut self) -> u16 {
        if let Some(high) = self.high {
            self.add(u16::from(high) << 8);
        }
        !self.sum
    }
}

/// Internet checksum of a contiguous byte string.
#[must_use]
pub fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = InternetChecksum::new();
    sum.update(bytes);
    sum.finish()
}
