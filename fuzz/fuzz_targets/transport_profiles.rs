#![no_main]

use libfuzzer_sys::fuzz_target;
use rama::{
    ua::profile::{capture::transport::TransportCapture, format::canonical::CanonicalValue},
    utils::octets::kib,
};

fuzz_target!(|bytes: &[u8]| {
    let max = kib(2);
    if bytes.len() > max {
        return;
    }
    let value = CanonicalValue::from_bytes(bytes.to_vec().into());
    if let Ok(capture) = TransportCapture::from_canonical(&value, max) {
        assert!(
            capture
                .canonical(max)
                .is_ok_and(|encoded| encoded.bytes == bytes)
        );
    }
});
