#![no_main]

use libfuzzer_sys::fuzz_target;
use neco_atproto_pds::api::PdsTokenIssuer;

fuzz_target!(|data: &[u8]| {
    if let Ok(token) = std::str::from_utf8(data) {
        let issuer = PdsTokenIssuer::new([0x42; 32]);
        let _ = issuer.verify(token);
    }
});
