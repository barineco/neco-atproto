#![no_main]

use libfuzzer_sys::fuzz_target;
use neco_atproto::drisl::decode_drisl;
use neco_cbor::decode_dag;

fuzz_target!(|data: &[u8]| {
    let _ = decode_drisl(data);
    let _ = decode_dag(data);
});
