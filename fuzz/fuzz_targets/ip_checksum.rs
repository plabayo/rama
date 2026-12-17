//! RFC 1071 checksum equivalence across arbitrary update boundaries.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rama::net::ip::{InternetChecksum, internet_checksum};

// Sum network-order pairs directly. Fold each carry immediately so this
// reference shares neither the native word size nor the block reduction.
fn reference(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        let word = u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or_default()]);
        sum += u32::from(word);
        if sum > 0xffff {
            sum -= 0xffff;
        }
    }
    !(sum as u16)
}

fuzz_target!(|input: &[u8]| {
    let expected = reference(input);
    assert_eq!(internet_checksum(input), expected);

    let mut checksum = InternetChecksum::new();
    let mut remaining = input;
    while let Some(&first) = remaining.first() {
        let len = (1 + usize::from(first)).min(remaining.len());
        let (part, rest) = remaining.split_at(len);
        checksum.update(part);
        checksum.update(&[]);
        remaining = rest;
    }
    assert_eq!(checksum.finish(), expected);

    // Check an unaligned suffix and a prefix copied with an odd byte pending.
    if let Some((&first, rest)) = input.split_first() {
        assert_eq!(internet_checksum(rest), reference(rest));
        let mut prefix = InternetChecksum::new();
        prefix.update(&[first]);
        let mut resumed = prefix.clone();
        resumed.update(rest);
        assert_eq!(resumed.finish(), expected);
        assert_eq!(prefix.finish(), !(u16::from(first) << 8));
    }
});
